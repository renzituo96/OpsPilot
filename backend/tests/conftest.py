import os
import tempfile
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest

# 确保导入 app.main 执行模块级 create_app() 时使用隔离临时数据库与临时配置，绝不向工作区写入游离 DB
_TMP = Path(tempfile.mkdtemp(prefix="opspilot-pytest-import-"))
_ROOT = Path(__file__).resolve().parents[2]

os.environ["DATABASE_PATH"] = str(_TMP / "import-default.db")
os.environ["KNOWLEDGE_BASE_DIR"] = str(_ROOT / "knowledge_base")
os.environ["PROMETHEUS_TARGETS_DIR"] = str(_TMP / "targets")
os.environ["SERVICES_CONFIG_FILE"] = str(_TMP / "nonexistent-services.yaml")
os.environ["LLM_API_KEY"] = ""
os.environ["FEISHU_WEBHOOK"] = ""
# 显式隔离宿主目录可能存在的 .env（load_dotenv 不覆盖已存在环境变量），保证鉴权与工具轮次默认值与代码一致
os.environ["API_ADMIN_TOKEN"] = ""
os.environ["LLM_TOOL_ROUNDS"] = "1"


@pytest.fixture(scope="session", autouse=True)
def _hermetic_no_external_http():
    """会话级网络隔离：在真实 socket 传输层阻断一切外网 HTTP（TestClient 的进程内 ASGITransport 不受影响）。"""
    def _blocked_handle(self, request):
        raise httpx.ConnectError("external network disabled in tests", request=request)

    with patch.object(httpx.HTTPTransport, "handle_request", _blocked_handle):
        yield
