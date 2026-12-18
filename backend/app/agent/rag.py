import math
import re
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any


def tokenize_mixed(text: str) -> list[str]:
    """
    轻量中英混合分词器（零外部重型依赖）：
    - 英文/数字/标识符按词切分并转小写（如 OOMKilled -> oomkilled, 5xx -> 5xx）
    - 中文按单字 + 二元组（bigram）切分，精准匹配如「内存溢出」「告警风暴」「磁盘满」等短语
    """
    if not text:
        return []
    text_low = text.lower()
    tokens: list[str] = []

    # 英文技术词、告警名、错误类、下划线标识
    ascii_words = re.findall(r"[a-z0-9][a-z0-9_\-\.]{1,}", text_low)
    for w in ascii_words:
        tokens.append(w)
        # 同时拆分子词（如 demo_service_high_cpu -> demo, service, high, cpu）
        parts = [p for p in re.split(r"[_\-\.]", w) if len(p) >= 2]
        if len(parts) > 1:
            tokens.extend(parts)

    # 中文连续段提取单字与双字词
    zh_chunks = re.findall(r"[\u4e00-\u9fff]+", text_low)
    for chunk in zh_chunks:
        for ch in chunk:
            tokens.append(ch)
        for i in range(len(chunk) - 1):
            tokens.append(chunk[i : i + 2])

    return tokens


@dataclass
class SOPDocument:
    filename: str
    title: str
    category: str
    content: str
    tokens: list[str]
    term_freqs: dict[str, int]
    updated_at: float


class SOPKnowledgeBase:
    """
    SOP-as-Code 轻量运维知识库（基于 BM25 检索）：
    - 直接读取 knowledge_base/*.md 普通 Markdown 文件
    - 支持一键热重载（reload），修改文档立即生效，无需独立向量库
    """

    def __init__(self, kb_dir: Path):
        self.kb_dir = Path(kb_dir)
        self._lock = threading.Lock()
        self._docs: list[SOPDocument] = []
        self._idf: dict[str, float] = {}
        self._avgdl: float = 1.0
        self._snapshot: tuple[tuple[str, int, int], ...] = ()
        self.last_loaded_at: float = 0.0
        self.reload()

    def _compute_snapshot(self) -> tuple[tuple[str, int, int], ...]:
        if not self.kb_dir.exists():
            return ()
        items: list[tuple[str, int, int]] = []
        for md_file in sorted(self.kb_dir.glob("*.md")):
            try:
                st = md_file.stat()
                items.append((md_file.name, st.st_mtime_ns, st.st_size))
            except OSError:
                continue
        return tuple(items)

    def reload_if_changed(self) -> dict[str, Any] | None:
        """检测 knowledge_base/*.md 文件新增/修改/删除并自动热重载，无需手动敲命令。"""
        current = self._compute_snapshot()
        if current != self._snapshot:
            return self.reload()
        return None

    def reload(self) -> dict[str, Any]:
        docs: list[SOPDocument] = []
        if self.kb_dir.exists():
            for md_file in sorted(self.kb_dir.glob("*.md")):
                try:
                    content = md_file.read_text(encoding="utf-8")
                except OSError:
                    continue
                title = md_file.stem
                category = "general"
                for line in content.splitlines():
                    stripped = line.strip()
                    if stripped.startswith("# "):
                        title = stripped[2:].strip()
                    elif "故障类别" in stripped:
                        m = re.search(r"`([^`]+)`", stripped)
                        if m:
                            category = m.group(1).strip()

                tokens = tokenize_mixed(f"{title}\n{md_file.stem}\n{content}")
                tf: dict[str, int] = {}
                for t in tokens:
                    tf[t] = tf.get(t, 0) + 1
                docs.append(
                    SOPDocument(
                        filename=md_file.name,
                        title=title,
                        category=category,
                        content=content,
                        tokens=tokens,
                        term_freqs=tf,
                        updated_at=md_file.stat().st_mtime,
                    )
                )

        # 计算 BM25 IDF
        total_docs = len(docs)
        df: dict[str, int] = {}
        for d in docs:
            for term in d.term_freqs:
                df[term] = df.get(term, 0) + 1

        idf: dict[str, float] = {}
        for term, freq in df.items():
            idf[term] = math.log(1.0 + (total_docs - freq + 0.5) / (freq + 0.5))

        avgdl = (sum(len(d.tokens) for d in docs) / total_docs) if total_docs else 1.0

        with self._lock:
            self._docs = docs
            self._idf = idf
            self._avgdl = max(avgdl, 1.0)
            self._snapshot = self._compute_snapshot()
            self.last_loaded_at = time.time()

        return {
            "count": total_docs,
            "files": [d.filename for d in docs],
            "loaded_at": self.last_loaded_at,
        }

    def list_documents(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {
                    "filename": d.filename,
                    "title": d.title,
                    "category": d.category,
                    "size_bytes": len(d.content.encode("utf-8")),
                    "preview": d.content[:240].strip(),
                    "content": d.content,
                }
                for d in self._docs
            ]

    def search(self, query: str, top_k: int = 2) -> list[dict[str, Any]]:
        q_tokens = tokenize_mixed(query)
        if not q_tokens:
            return []

        k1 = 1.5
        b = 0.75
        scored: list[tuple[float, SOPDocument]] = []

        with self._lock:
            for doc in self._docs:
                score = 0.0
                dl = len(doc.tokens)
                for term in set(q_tokens):
                    tf = doc.term_freqs.get(term, 0)
                    if tf == 0:
                        continue
                    idf = self._idf.get(term, 0.5)
                    denom = tf + k1 * (1.0 - b + b * dl / self._avgdl)
                    score += idf * (tf * (k1 + 1.0)) / denom

                # 精确命中告警名/类别时给小幅加权
                if doc.category != "general" and doc.category.lower() in query.lower():
                    score += 3.0

                if score > 0:
                    scored.append((score, doc))

        scored.sort(key=lambda x: x[0], reverse=True)
        results = []
        for sc, doc in scored[:top_k]:
            results.append(
                {
                    "filename": doc.filename,
                    "title": doc.title,
                    "category": doc.category,
                    "score": round(sc, 3),
                    "content": doc.content,
                }
            )
        return results
