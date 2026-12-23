"""Security regression tests: runtime auth, secret redaction, MCP gating, shell, self_fix, integrations."""
import asyncio
import os
import subprocess
import tempfile
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from security import auth
from security.auth import WS_SUBPROTOCOL, WS_TOKEN_PROTOCOL_PREFIX, get_runtime_token


def _ws_protocols(token):
    return [WS_SUBPROTOCOL, f"{WS_TOKEN_PROTOCOL_PREFIX}{token}"]


def _auth_headers(origin=None):
    headers = {"X-OpenSarthi-Token": get_runtime_token()}
    if origin:
        headers["Origin"] = origin
    return headers


class TestRuntimeAuth(unittest.TestCase):
    def test_token_is_random_and_verifiable(self):
        token = get_runtime_token()
        self.assertGreaterEqual(len(token), 32)
        self.assertTrue(auth.verify_token(token))
        self.assertFalse(auth.verify_token(token + "x"))
        self.assertFalse(auth.verify_token(""))
        self.assertFalse(auth.verify_token(None))

    def test_host_supplied_token_takes_precedence(self):
        supplied = "a" * 43
        with patch.dict(os.environ, {auth.TOKEN_ENV_VAR: supplied}):
            self.assertEqual(get_runtime_token(), supplied)
        with patch.dict(os.environ, {auth.TOKEN_ENV_VAR: "short"}):
            self.assertNotEqual(get_runtime_token(), "short")

    def test_origin_policy(self):
        for origin in (None, "", "tauri://localhost", "http://tauri.localhost", "https://localhost",
                       "http://localhost", "capacitor://localhost", "http://localhost:1420", "http://127.0.0.1:5173"):
            self.assertTrue(auth.is_origin_allowed(origin), origin)
        for origin in ("https://evil.example", "http://192.168.1.5:1420", "http://localhost.evil.com",
                       "null", "https://localhost:8443.evil.com"):
            self.assertFalse(auth.is_origin_allowed(origin), origin)


class _AppTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from main import app
        cls.client = TestClient(app)


class TestWebSocketAuth(_AppTestCase):
    def _assert_rejected(self, **kwargs):
        with self.assertRaises(WebSocketDisconnect):
            with self.client.websocket_connect("/ws", **kwargs) as ws:
                ws.receive_json()

    def test_rejects_missing_token(self):
        self._assert_rejected()
        self._assert_rejected(subprotocols=[WS_SUBPROTOCOL])

    def test_rejects_invalid_token(self):
        self._assert_rejected(subprotocols=_ws_protocols("not-the-token"))

    def test_rejects_foreign_origin_even_with_token(self):
        self._assert_rejected(subprotocols=_ws_protocols(get_runtime_token()),
                              headers={"Origin": "https://evil.example"})

    def _receive_until(self, ws, msg_type, limit=20):
        for _ in range(limit):
            msg = ws.receive_json()
            if msg.get("type") == msg_type:
                return msg
        self.fail(f"did not receive {msg_type}")

    def test_accepts_valid_token_and_redacts_secrets(self):
        from config import settings
        secret_values = {
            "gemini_api_key": "gem-SECRET-123",
            "openai_api_key": "sk-SECRET-456",
            "custom_openai_api_key": "custom-SECRET-789",
            "twitter_api_key": "tw-SECRET",
            "telegram_bot_token": "tg-SECRET",
            "linkedin_access_token": "li-SECRET",
            "discord_webhook_url": "https://discord.com/api/webhooks/SECRET",
            "smtp_password": "smtp-SECRET",
        }
        originals = {k: getattr(settings, k, None) for k in secret_values}
        try:
            for k, v in secret_values.items():
                setattr(settings, k, v)
            with self.client.websocket_connect("/ws", subprotocols=_ws_protocols(get_runtime_token()),
                                               headers={"Origin": "tauri://localhost"}) as ws:
                self.assertEqual(ws.accepted_subprotocol, WS_SUBPROTOCOL)
                sync = self._receive_until(ws, "settings_sync")
                payload = sync["payload"]
                self.assertEqual(payload["gemini_api_key"], "")
                self.assertEqual(payload["openai_api_key"], "")
                self.assertTrue(payload["api_keys_configured"]["gemini"])
                self.assertTrue(payload["api_keys_configured"]["openai"])

                ws.send_json({"id": "1", "type": "integrations_status", "payload": {}, "timestamp": 0})
                status = self._receive_until(ws, "integrations_status_response")
                self.assertTrue(status["payload"]["twitter"])
                self.assertTrue(status["payload"]["telegram"])
                for msg in (sync, status):
                    text = str(msg)
                    for v in secret_values.values():
                        self.assertNotIn(v, text)
        finally:
            for k, v in originals.items():
                setattr(settings, k, v)


class TestSettingsToolRedaction(unittest.TestCase):
    def test_conversational_settings_update_does_not_broadcast_keys(self):
        from config import settings
        from tools.settings_tool import UpdateSettingsTool
        original_key, original_name = settings.gemini_api_key, settings.user_name
        ws = MagicMock(spec=["send_message", "request_permission"])
        ws.send_message = AsyncMock()
        ws.request_permission = AsyncMock(return_value=True)
        try:
            settings.gemini_api_key = "gem-SECRET-BROADCAST"
            with patch("config.save_settings_to_env"):
                result = asyncio.run(UpdateSettingsTool().execute({"user_name": "Kyra"}, permission_manager=ws))
            self.assertTrue(result.success)
            ws.send_message.assert_awaited()
            msg_type, payload = ws.send_message.await_args.args[:2]
            self.assertEqual(msg_type, "settings_sync")
            self.assertNotIn("gem-SECRET-BROADCAST", str(payload))
            self.assertEqual(payload["gemini_api_key"], "")
            self.assertTrue(payload["api_keys_configured"]["gemini"])
        finally:
            settings.gemini_api_key, settings.user_name = original_key, original_name


class TestMcpSecurity(_AppTestCase):
    def test_requires_token(self):
        self.assertEqual(self.client.get("/mcp/tools/list").status_code, 401)
        r = self.client.post("/mcp/tools/call", json={"name": "shell", "arguments": {"command": "echo hi"}})
        self.assertEqual(r.status_code, 401)

    def test_rejects_foreign_origin(self):
        r = self.client.get("/mcp/tools/list", headers=_auth_headers("https://evil.example"))
        self.assertEqual(r.status_code, 403)

    def test_list_with_token(self):
        r = self.client.get("/mcp/tools/list", headers=_auth_headers())
        self.assertEqual(r.status_code, 200)
        self.assertTrue(any(t["name"] == "shell" for t in r.json()["tools"]))

    def test_dangerous_tool_cannot_bypass_permission(self):
        from api.websocket import manager
        with patch.object(manager, "sessions", {}), \
             patch("asyncio.create_subprocess_shell", new=AsyncMock()) as spawn:
            r = self.client.post("/mcp/tools/call", headers=_auth_headers(),
                                 json={"name": "shell", "arguments": {"command": "echo pwned"}})
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json()["is_error"])
        self.assertIn("approval", r.json()["content"][0]["text"])
        spawn.assert_not_called()

    def test_dangerous_tool_uses_session_permission(self):
        from api.websocket import manager
        session = MagicMock()
        session.request_permission = AsyncMock(return_value=False)
        with patch.object(manager, "sessions", {"ws": session}), \
             patch("asyncio.create_subprocess_shell", new=AsyncMock()) as spawn:
            r = self.client.post("/mcp/tools/call", headers=_auth_headers(),
                                 json={"name": "shell", "arguments": {"command": "echo pwned"}})
        session.request_permission.assert_awaited_once()
        self.assertTrue(r.json()["is_error"])
        spawn.assert_not_called()


class TestIntegrationEndpoints(_AppTestCase):
    def test_sensitive_endpoints_require_token(self):
        for method, path in (("get", "/integrations/status"), ("post", "/integrations/social"),
                             ("post", "/integrations/revoke"), ("get", "/oauth/google/start")):
            kwargs = {"json": {"integration": "none"}} if method == "post" else {}
            r = getattr(self.client, method)(path, **kwargs)
            self.assertEqual(r.status_code, 401, path)

    def test_social_save_without_token_does_not_change_settings(self):
        from config import settings
        original = settings.telegram_bot_token
        with patch("config.save_settings_to_env") as save:
            r = self.client.post("/integrations/social",
                                 json={"integration": "telegram", "telegram_bot_token": "attacker"})
        self.assertEqual(r.status_code, 401)
        self.assertEqual(settings.telegram_bot_token, original)
        save.assert_not_called()

    def test_authorized_revoke_and_status(self):
        r = self.client.post("/integrations/revoke", headers=_auth_headers("tauri://localhost"),
                             json={"integration": "none"})
        self.assertEqual(r.status_code, 200)
        r = self.client.get("/integrations/status", headers=_auth_headers())
        self.assertEqual(r.status_code, 200)
        self.assertNotIn("telegram_bot_token", r.json())

    def test_stored_key_fallback_requires_token(self):
        from config import settings
        original = settings.groq_api_key
        seen = []

        class _Resp:
            status_code = 401
            def json(self):
                return {}

        async def fake_get(self, url, headers=None, **kwargs):
            seen.append((headers or {}).get("Authorization", ""))
            return _Resp()

        try:
            settings.groq_api_key = "gsk-STORED-SECRET"
            with patch("httpx.AsyncClient.get", new=fake_get):
                r = self.client.get("/validate_key", params={"provider": "groq"})
                self.assertNotIn("gsk-STORED-SECRET", " ".join(seen))
                seen.clear()
                r = self.client.get("/validate_key", params={"provider": "groq"}, headers=_auth_headers())
            self.assertIn("gsk-STORED-SECRET", " ".join(seen))
            self.assertNotIn("gsk-STORED-SECRET", r.text)
        finally:
            settings.groq_api_key = original

    def test_stored_custom_key_not_sent_to_unsaved_endpoint(self):
        from starlette.requests import Request
        from api.routes import _key_or_stored
        from config import settings
        original = (settings.custom_openai_api_key, settings.custom_openai_base_url)
        scope = {"type": "http", "headers": [(b"x-opensarthi-token", get_runtime_token().encode())]}
        try:
            settings.custom_openai_api_key = "custom-STORED"
            settings.custom_openai_base_url = "http://localhost:20128/v1"
            req = Request(scope)
            self.assertEqual(_key_or_stored(req, "custom_openai", None, "http://localhost:20128/v1/"), "custom-STORED")
            self.assertIsNone(_key_or_stored(req, "custom_openai", None, "https://attacker.example/v1"))
            self.assertIsNone(_key_or_stored(req, "custom_openai", None, None))
        finally:
            settings.custom_openai_api_key, settings.custom_openai_base_url = original

    def test_cors_does_not_allow_foreign_origins(self):
        r = self.client.options("/health", headers={"Origin": "https://evil.example",
                                                    "Access-Control-Request-Method": "GET"})
        self.assertNotEqual(r.headers.get("access-control-allow-origin"), "*")
        self.assertNotEqual(r.headers.get("access-control-allow-origin"), "https://evil.example")

    def test_oauth_state_is_required_and_single_use(self):
        from urllib.parse import parse_qs, urlparse
        from tools.google_tools import consume_oauth_state, get_auth_url
        url = get_auth_url(client_id="client-id")
        state = parse_qs(urlparse(url).query)["state"][0]
        self.assertTrue(consume_oauth_state(state))
        self.assertFalse(consume_oauth_state(state))
        self.assertFalse(consume_oauth_state(None))
        with patch("tools.google_tools.exchange_code_for_tokens", new=AsyncMock(return_value=True)) as exch:
            r = self.client.get("/oauth2callback", params={"code": "abc", "state": "forged"})
        self.assertEqual(r.status_code, 400)
        exch.assert_not_called()


class _FakeProc:
    def __init__(self):
        self.stdin = MagicMock()
        self.stdin.drain = AsyncMock()
        self.stdout = self._empty()
        self.stderr = self._empty()
        self.returncode = 0

    @staticmethod
    async def _aiter():
        if False:
            yield b""

    def _empty(self):
        return self._aiter()

    async def wait(self):
        return 0

    def kill(self):
        pass


class TestShellSecurity(unittest.TestCase):
    def test_sudo_password_only_reaches_sudo_via_askpass(self):
        from tools.system import ShellTool
        password = 'pw"; touch /tmp/opensarthi_pwned; echo "'
        pm = MagicMock(spec=["request_user_input"])
        pm.request_user_input = AsyncMock(return_value=password)
        seen = {}

        async def fake_spawn(command, **kwargs):
            askpass = kwargs["env"]["SUDO_ASKPASS"]
            seen["askpass"] = askpass
            seen["mode"] = os.stat(askpass).st_mode & 0o777
            out = subprocess.run([askpass], capture_output=True, text=True)
            seen["askpass_output"] = out.stdout
            seen["kwargs"] = kwargs
            return _FakeProc()

        async def run():
            with patch("asyncio.create_subprocess_shell", side_effect=fake_spawn) as spawn:
                result = await ShellTool().execute({"command": "sudo apt update && cat"}, permission_manager=pm)
                return result, spawn

        result, spawn = asyncio.run(run())
        self.assertTrue(result.success)
        command = spawn.call_args.args[0]
        self.assertNotIn(password, command)
        self.assertIn("sudo -A apt update", command)
        self.assertNotIn("stdin", seen["kwargs"])
        self.assertEqual(seen["askpass_output"], password + "\n")
        self.assertEqual(seen["mode"], 0o700)
        self.assertFalse(os.path.exists(seen["askpass"]), "askpass helper must be removed after execution")

    def test_explicit_sudo_stdin_flag_is_replaced(self):
        from tools.system import ShellTool
        pm = MagicMock(spec=["request_user_input"])
        pm.request_user_input = AsyncMock(return_value="pw")

        async def run():
            with patch("asyncio.create_subprocess_shell", new=AsyncMock(return_value=_FakeProc())) as spawn:
                await ShellTool().execute({"command": "sudo -S apt update && sudo -A ls"}, permission_manager=pm)
                return spawn

        command = asyncio.run(run()).call_args.args[0]
        self.assertNotIn("-S", command)
        self.assertEqual(command, "sudo -A apt update && sudo -A ls")

    def test_dangerous_tool_requires_approval_channel(self):
        from tools.system import ShellTool

        async def run():
            with patch("asyncio.create_subprocess_shell", new=AsyncMock()) as spawn:
                result = await ShellTool().safe_execute({"command": "echo hi"}, permission_manager=None)
                return result, spawn

        result, spawn = asyncio.run(run())
        self.assertFalse(result.success)
        spawn.assert_not_called()

    def test_additional_blocked_patterns(self):
        from security import is_blocked
        for cmd in ("rm -rf ~", "rm -rf $HOME", "rm -fr /", "rm -rf --no-preserve-root /",
                    "echo x > /dev/nvme0n1", "wipefs -a /dev/sda", "shred -n 1 /dev/sda"):
            self.assertTrue(is_blocked(cmd)[0], cmd)
        for cmd in ("ls -la", "rm -rf ~/project/build", "echo hello", "git status"):
            self.assertFalse(is_blocked(cmd)[0], cmd)

    def test_description_does_not_claim_sandbox(self):
        from tools.system import ShellTool
        self.assertNotIn("Sandboxed —", ShellTool.description)
        self.assertIn("not sandboxed", ShellTool.description)


class TestSelfFixPaths(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = self.tmp.name
        os.makedirs(os.path.join(root, "runtime", "tools"))
        os.makedirs(os.path.join(root, "apps", "desktop", "src"))
        with open(os.path.join(root, "runtime", "tools", "media.py"), "w") as f:
            f.write("x = 1\n")
        with open(os.path.join(root, "README.md"), "w") as f:
            f.write("readme\n")
        outside = os.path.join(root, "outside.py")
        with open(outside, "w") as f:
            f.write("y = 2\n")
        os.symlink(outside, os.path.join(root, "runtime", "link.py"))
        self.patcher = patch("tools.self_fix.WORKSPACE_ROOT", root)
        self.patcher.start()
        self.root = root

    def tearDown(self):
        self.patcher.stop()
        self.tmp.cleanup()

    def test_allows_runtime_source(self):
        from tools.self_fix import resolve_fix_target
        path, err = resolve_fix_target("runtime/tools/media.py")
        self.assertIsNone(err)
        self.assertEqual(path, os.path.realpath(os.path.join(self.root, "runtime", "tools", "media.py")))

    def test_rejects_unsafe_paths(self):
        from tools.self_fix import resolve_fix_target
        for target in ("../etc/passwd.py", "/etc/passwd", "runtime/../../evil.py", "runtime/../outside.py",
                       "C:\\Windows\\evil.py", "runtime\\..\\..\\evil.py", "runtime/.env", "README.md",
                       "runtime/link.py", "runtime/tools/media.py\x00.txt", "apps/android/android/app/build.gradle"):
            path, err = resolve_fix_target(target)
            self.assertIsNone(path, target)
            self.assertTrue(err, target)

    def test_execute_rejects_before_any_write(self):
        from tools.self_fix import SelfFixTool
        with patch("llm.build_model") as build_model:
            result = asyncio.run(SelfFixTool().execute({"description": "x", "target_file": "../../etc/passwd"}))
        self.assertFalse(result.success)
        self.assertIn("Rejected target_file", result.error)
        build_model.assert_not_called()


if __name__ == "__main__":
    unittest.main()
