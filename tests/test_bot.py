import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from tgbo.bot import Bot, Config, Router, Telegram, TelegramError, SERVICE_ACTIONS


class BotTests(unittest.TestCase):
    def setUp(self):
        self.api, self.router = Mock(), Mock()
        self.now = 100
        self.bot = Bot(Config("1:secret", frozenset([42])), self.api, self.router, lambda: self.now)

    def message(self, text, uid=42, kind="private", **extras):
        return {"message": {"from": {"id": uid}, "chat": {"id": uid, "type": kind},
                            "text": text, "date": int(time.time()), **extras}}

    def callback(self, nonce=None, uid=42, kind="private"):
        if nonce is None:
            nonce = self.bot.pending[42][0]
        return {"callback_query": {"id": "q1", "from": {"id": uid},
                "message": {"chat": {"id": uid, "type": kind}}, "data": "confirm:" + nonce}}

    def test_unauthorized_silent(self):
        self.bot.handle(self.message("/reboot", uid=99))
        self.bot.handle(self.message("/status", kind="group"))
        self.api.send.assert_not_called()
        self.router.action.assert_not_called()

    def test_forwarded_and_old_ignored(self):
        self.bot.handle(self.message("/reboot", forward_origin={"type": "user"}))
        self.bot.handle(self.message("/reboot", date=int(time.time()) - 300))
        self.assertFalse(self.bot.pending)

    def test_status(self):
        self.router.status.return_value = "OK"
        self.bot.handle(self.message("/status"))
        self.api.send.assert_called_once_with(42, "OK")

    def test_confirmation_one_use(self):
        self.bot.handle(self.message("/reboot"))
        self.router.action.assert_not_called()
        callback = self.callback()
        self.bot.handle(callback)
        self.bot.handle(callback)
        self.router.action.assert_called_once_with("reboot")

    def test_expired_confirmation(self):
        self.bot.handle(self.message("/wifi_off"))
        self.now += 61
        self.bot.handle(self.callback())
        self.router.action.assert_not_called()

    def test_wrong_nonce_does_not_consume_valid_confirmation(self):
        self.bot.handle(self.message("/reboot"))
        self.bot.handle(self.callback("wrong"))
        self.router.action.assert_not_called()
        self.bot.handle(self.callback())
        self.router.action.assert_called_once_with("reboot")

    def test_callback_other_user_rejected(self):
        self.bot.handle(self.message("/reboot"))
        self.bot.handle(self.callback(uid=99))
        self.router.action.assert_not_called()

    def test_cancel_and_replacement(self):
        self.bot.handle(self.message("/reboot"))
        old = self.callback()
        self.bot.handle(self.message("/wifi_on"))
        self.bot.handle(old)
        self.router.action.assert_not_called()
        self.bot.handle(self.message("/cancel"))
        self.assertFalse(self.bot.pending)

    def test_no_shell_commands(self):
        self.bot.handle(self.message("/exec rm -rf /"))
        self.router.action.assert_not_called()

    def test_router_error_reported(self):
        self.router.status.side_effect = subprocess.TimeoutExpired("ubus", 20)
        self.bot.handle(self.message("/status"))
        self.assertIn("Не удалось", self.api.send.call_args.args[1])

    def test_service_commands_confirm_and_execute_once(self):
        for action in SERVICE_ACTIONS:
            with self.subTest(action=action):
                self.router.reset_mock()
                self.bot.handle(self.message("/" + action))
                self.router.action.assert_not_called()
                self.assertIn("Автоматического отката нет", self.api.send.call_args.args[1])
                callback = self.callback()
                self.bot.handle(callback)
                self.bot.handle(callback)
                self.router.action.assert_called_once_with(action)

    def test_service_status_aliases(self):
        self.router.service_status.return_value = "service status"
        for command in ("zapret2", "zapret2_status", "passwall2", "passwall2_status"):
            self.bot.handle(self.message("/" + command))
            self.router.service_status.assert_called_with(command.split("_")[0])
            self.api.send.assert_called_with(42, "service status")
        self.router.action.assert_not_called()

    def test_service_access_expiry_cancel_and_failed_action(self):
        self.bot.handle(self.message("/passwall2_stop", uid=99))
        self.assertFalse(self.bot.pending)
        self.bot.handle(self.message("/passwall2_stop"))
        callback = self.callback()
        self.now += 61
        self.bot.handle(callback)
        self.router.action.assert_not_called()
        self.bot.handle(self.message("/zapret2_restart"))
        callback = self.callback()
        self.bot.handle(self.message("/cancel"))
        self.bot.handle(callback)
        self.router.action.assert_not_called()
        self.bot.handle(self.message("/zapret2_start"))
        callback = self.callback()
        self.router.action.side_effect = FileNotFoundError()
        self.bot.handle(callback)
        self.bot.handle(callback)
        self.router.action.assert_called_once_with("zapret2_start")
        self.assertFalse(self.bot.pending)

    def test_service_status_failure_reported(self):
        self.router.service_status.side_effect = subprocess.TimeoutExpired("init", 20)
        self.bot.handle(self.message("/passwall2"))
        self.assertIn("Не удалось", self.api.send.call_args.args[1])

    def test_no_action_if_notification_fails(self):
        self.bot.handle(self.message("/reboot"))
        callback = self.callback()
        self.api.send.side_effect = TelegramError("offline")
        with self.assertRaises(TelegramError):
            self.bot.handle(callback)
        self.router.action.assert_not_called()
        self.assertFalse(self.bot.pending)


class ConfigTests(unittest.TestCase):
    def load(self, data, mode=0o600):
        with tempfile.TemporaryDirectory() as directory:
            filename = Path(directory) / "config.json"
            filename.write_text(json.dumps(data))
            filename.chmod(mode)
            return Config.load(filename)

    def test_valid(self):
        config = self.load({"bot_token": "1:secret", "allowed_user_ids": [42]})
        self.assertEqual(config.allowed_users, frozenset([42]))

    def test_service_config(self):
        config = self.load({"bot_token": "1:secret", "allowed_user_ids": [42],
                            "zapret2_service": "zapret"})
        self.assertEqual(config.zapret2_service, "zapret")
        for value in ("../../bin/sh", "passwall2", "zapret; reboot", [], None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.load({"bot_token": "1:secret", "allowed_user_ids": [42],
                           "zapret2_service": value})

    def test_reject_unsafe_permissions(self):
        with self.assertRaises(ValueError):
            self.load({"bot_token": "1:secret", "allowed_user_ids": [42]}, 0o644)

    def test_no_empty_or_invalid_allowlist(self):
        for users in ([], [True], ["42"], [-1], "42"):
            with self.subTest(users=users), self.assertRaises(ValueError):
                self.load({"bot_token": "1:secret", "allowed_user_ids": users})

    def test_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "real"
            target.write_text("{}")
            link = Path(directory) / "link"
            link.symlink_to(target)
            with self.assertRaises(OSError):
                Config.load(link)


class RouterTests(unittest.TestCase):
    @patch.object(Router, "run")
    def test_service_action_fixed_vectors(self, run):
        router = Router()
        for action, (service, verb) in SERVICE_ACTIONS.items():
            router.action(action)
            run.assert_called_with("/etc/init.d/" + service, verb)
        Router("zapret").action("zapret2_restart")
        run.assert_called_with("/etc/init.d/zapret", "restart")
        for invalid in ("passwall2_reload", "zapret2_start;reboot", "ssh_start"):
            with self.assertRaises(KeyError):
                router.action(invalid)
        with self.assertRaises(ValueError):
            Router("../../bin/sh")

    @patch("tgbo.bot.os.path.isfile", return_value=True)
    @patch("tgbo.bot.os.access", return_value=True)
    @patch("tgbo.bot.subprocess.run")
    def test_service_status(self, run, access, isfile):
        run.side_effect = [subprocess.CompletedProcess([], 0), subprocess.CompletedProcess([], 1)]
        text = Router().service_status("passwall2")
        self.assertIn("init-скрипт сообщает: запущен", text)
        self.assertIn("Автозапуск: выключен", text)
        self.assertEqual(run.call_args_list[0].args[0], ("/etc/init.d/passwall2", "status"))
        self.assertEqual(run.call_args_list[1].args[0], ("/etc/init.d/passwall2", "enabled"))
        self.assertFalse(run.call_args.kwargs["check"])

    @patch("tgbo.bot.os.path.isfile", return_value=True)
    @patch("tgbo.bot.os.access", return_value=True)
    @patch("tgbo.bot.subprocess.run")
    def test_service_nonzero_status_is_not_claimed_stopped(self, run, access, isfile):
        run.side_effect = [subprocess.CompletedProcess([], 5), subprocess.CompletedProcess([], 2)]
        text = Router("zapret").service_status("zapret2")
        self.assertIn("работа не подтверждена", text)
        self.assertIn("Автозапуск: неизвестен", text)
        self.assertIn("/etc/init.d/zapret", text)

    @patch("tgbo.bot.os.path.isfile", return_value=False)
    @patch("tgbo.bot.subprocess.run")
    def test_missing_service_does_not_execute(self, run, isfile):
        self.assertIn("не найден", Router().service_status("zapret2"))
        run.assert_not_called()

    @patch.object(Router, "run")
    def test_status_with_wan(self, run):
        run.side_effect = [
            json.dumps({"model": "Test router", "release": {"description": "OpenWrt"}}),
            json.dumps({"uptime": 3600, "load": [65536, 32768, 0],
                        "memory": {"free": 1048576, "total": 2097152}}),
            json.dumps({"up": True, "ipv4-address": [{"address": "192.0.2.1"}]}),
        ]
        text = Router().status()
        self.assertIn("Test router", text)
        self.assertIn("192.0.2.1", text)
        self.assertIn("1.00 / 0.50 / 0.00", text)
        self.assertEqual(run.call_args_list[0].args, ("/bin/ubus", "call", "system", "board"))

    @patch.object(Router, "run")
    def test_status_without_wan_interface(self, run):
        run.side_effect = ["{}", "{}", subprocess.CalledProcessError(1, "ubus")]
        self.assertIn("WAN: недоступен", Router().status())

    @patch("tgbo.bot.subprocess.run")
    def test_fixed_argument_vectors(self, run):
        Router().action("wifi_off")
        run.assert_called_once_with(("/sbin/wifi", "down"), capture_output=True,
                                    text=True, timeout=20, check=True)
        with self.assertRaises(KeyError):
            Router().action("rm -rf /")

    @patch("tgbo.bot.Path.read_text")
    @patch("tgbo.bot.Path.exists", return_value=True)
    def test_lease_parsing(self, exists, read):
        read.return_value = "0 aa:bb:cc:dd:ee:ff 192.168.1.2 laptop *\n1 aa:bb 192.168.1.3 expired *\nbad\n"
        text = Router().clients()
        self.assertIn("laptop", text)
        self.assertNotIn("expired", text)


class TelegramTests(unittest.TestCase):
    def test_network_error_does_not_expose_token(self):
        api = Telegram("1:VERY_SECRET")
        api.opener = Mock()
        api.opener.open.side_effect = OSError("https://api.telegram.org/bot1:VERY_SECRET/")
        with self.assertRaises(TelegramError) as caught:
            api.call("getUpdates")
        self.assertNotIn("VERY_SECRET", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
