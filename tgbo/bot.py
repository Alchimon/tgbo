"""Small, outbound-only Telegram bot for OpenWrt (Python standard library)."""
import ipaddress
import json
import logging
import os
import secrets
import signal
import stat
import subprocess
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

LOG = logging.getLogger("tgbo")
HELP = """Управление OpenWrt
/status — состояние роутера
/clients — действующие DHCP-аренды (не список онлайн-устройств)
/wifi — состояние Wi-Fi
/wifi_on — включить Wi-Fi
/wifi_off — выключить Wi-Fi (с подтверждением)
/reboot — перезагрузить роутер (с подтверждением)
/zapret2, /passwall2 — состояние сервиса и автозапуск
/zapret2_start, /zapret2_stop, /zapret2_restart
/passwall2_start, /passwall2_stop, /passwall2_restart
/zapret2_enable, /zapret2_disable — автозапуск
/passwall2_enable, /passwall2_disable — автозапуск
Все изменения сервисов — с подтверждением.
/cancel — отменить ожидающее действие
/help — эта справка

Изменения Wi-Fi временные: конфигурация UCI не меняется.
Без интернета на роутере бот недоступен."""


SERVICE_NAMES = ("zapret2", "passwall2")
SERVICE_VERBS = {
    "start": "Запустить", "stop": "Остановить", "restart": "Перезапустить",
    "enable": "Включить автозапуск", "disable": "Выключить автозапуск",
}
ACTION_LABELS = {
    "wifi_on": "Включить Wi-Fi?", "wifi_off": "Выключить Wi-Fi?",
    "reboot": "Перезагрузить роутер?",
}
SERVICE_ACTIONS = {}
for _service in SERVICE_NAMES:
    for _verb, _label in SERVICE_VERBS.items():
        _action = _service + "_" + _verb
        SERVICE_ACTIONS[_action] = (_service, _verb)
        ACTION_LABELS[_action] = _label + " " + _service + "?"
SERVICE_WARNING = (
    " Если доступ к Telegram зависит от этого сервиса, бот может стать недоступен."
    " Автоматического отката нет."
)


@dataclass(frozen=True)
class Config:
    token: str
    allowed_users: frozenset
    zapret2_service: str = "zapret2"

    @classmethod
    def load(cls, filename):
        path = Path(filename)
        # Open once; reject symlinks and group/world-readable secrets.
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd) as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
                raise ValueError("Config must be a regular file with mode 600")
            data = json.load(handle)
        token = data.get("bot_token", "")
        users = data.get("allowed_user_ids", [])
        if not isinstance(token, str) or not token or ":" not in token or any(c.isspace() for c in token):
            raise ValueError("Invalid bot_token")
        if not isinstance(users, list) or not users or any(type(x) is not int or x <= 0 for x in users):
            raise ValueError("allowed_user_ids must be a nonempty list of positive integers")
        service = data.get("zapret2_service", "zapret2")
        if service not in ("zapret2", "zapret"):
            raise ValueError("zapret2_service must be zapret2 or zapret")
        return cls(token, frozenset(users), service)


class TelegramError(Exception):
    """Sanitized error: never include the token-bearing request URL."""


class Telegram:
    def __init__(self, token):
        self.base = "https://api.telegram.org/bot" + token + "/"
        # Do not inherit HTTP proxies from the environment for privileged control.
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def call(self, method, **params):
        request = urllib.request.Request(
            self.base + method,
            data=json.dumps(params).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        try:
            with self.opener.open(request, timeout=45) as response:
                data = json.load(response)
        except urllib.error.HTTPError as exc:
            raise TelegramError("Telegram HTTP error %s" % exc.code) from None
        except (OSError, ValueError):
            raise TelegramError("Telegram network or response error") from None
        if not data.get("ok"):
            raise TelegramError("Telegram API rejected request")
        return data.get("result")

    def send(self, chat_id, text, reply_markup=None):
        params = {"chat_id": chat_id, "text": text[:3500]}
        if reply_markup is not None:
            params["reply_markup"] = reply_markup
        return self.call("sendMessage", **params)


class Router:
    def __init__(self, zapret2_service="zapret2"):
        if zapret2_service not in ("zapret2", "zapret"):
            raise ValueError("Invalid zapret2 service name")
        self.service_paths = {
            "zapret2": "/etc/init.d/" + zapret2_service,
            "passwall2": "/etc/init.d/passwall2",
        }

    def service_status(self, name):
        path = self.service_paths[name]
        if not os.path.isfile(path) or not os.access(path, os.X_OK):
            return (name + ": init-скрипт не найден или не исполняемый: " + path
                    + ". Проверьте установку; для zapret2 также zapret2_service в конфигурации бота.")
        # Scripts differ in their status output and nonzero exit codes. Never expose
        # raw output (it can contain proxy credentials); don't infer health from pids.
        status = subprocess.run((path, "status"), capture_output=True, timeout=20, check=False)
        enabled = subprocess.run((path, "enabled"), capture_output=True, timeout=20, check=False)
        state = ("init-скрипт сообщает: запущен" if status.returncode == 0 else
                 "работа не подтверждена (остановлен, status не поддерживается или ошибка; код %s)"
                 % status.returncode)
        boot = {0: "включён", 1: "выключен"}.get(enabled.returncode, "неизвестен")
        return (name + " (" + path + "): " + state + ". Автозапуск: " + boot
                + ". Это не проверка работоспособности обхода/прокси.")

    @staticmethod
    def run(*args):
        # No shell, no user-controlled arguments, bounded execution time.
        result = subprocess.run(args, capture_output=True, text=True, timeout=20, check=True)
        return result.stdout

    def status(self):
        board = json.loads(self.run("/bin/ubus", "call", "system", "board"))
        info = json.loads(self.run("/bin/ubus", "call", "system", "info"))
        try:
            wan = json.loads(self.run("/bin/ubus", "call", "network.interface.wan", "status"))
            addresses = ", ".join(str(ipaddress.ip_address(x["address"])) for x in wan.get("ipv4-address", []))
            wan_text = ("подключён" if wan.get("up") else "отключён") + (" · " + addresses if addresses else "")
        except (OSError, ValueError, subprocess.SubprocessError):
            wan_text = "недоступен (интерфейс wan не найден или ошибка ubus)"
        memory = info.get("memory", {})
        mib = 1024 * 1024
        load = info.get("load", [])
        return "\n".join([
            "Роутер: " + str(board.get("model", "OpenWrt")),
            "Версия: " + str(board.get("release", {}).get("description", "неизвестна")),
            "Время работы: %.1f ч" % (info.get("uptime", 0) / 3600),
            "Нагрузка (1/5/15 мин): " + " / ".join("%.2f" % (x / 65536) for x in load),
            "RAM: свободно %.1f / %.1f МиБ (без учёта кеша)" % (
                memory.get("free", 0) / mib, memory.get("total", 0) / mib),
            "WAN: " + wan_text,
        ])

    def clients(self):
        path = Path("/tmp/dhcp.leases")
        if not path.exists():
            return "Файл DHCP-аренд dnsmasq отсутствует. Другие DHCP-серверы пока не поддерживаются."
        lines = []
        now = time.time()
        for line in path.read_text(errors="replace").splitlines():
            fields = line.split()
            if len(fields) < 4:
                continue
            try:
                expiry = int(fields[0])
                ipaddress.ip_address(fields[2])
            except ValueError:
                continue
            if expiry and expiry < now:
                continue
            name = "".join(c for c in fields[3] if c.isprintable())[:64]
            lines.append("{} · {} · {}".format(fields[2], fields[1], name))
        return "Действующие DHCP-аренды (не признак онлайн):\n" + ("\n".join(lines) or "Нет аренд.")

    def wifi(self):
        radios = json.loads(self.run("/sbin/wifi", "status"))
        return "\n".join("{}: {}".format(name, "включено" if state.get("up") else "выключено")
                         for name, state in radios.items()) or "Wi-Fi радиомодули не найдены."

    def action(self, name):
        if name in SERVICE_ACTIONS:
            service, verb = SERVICE_ACTIONS[name]
            self.run(self.service_paths[service], verb)
            return
        commands = {
            "wifi_on": ("/sbin/wifi", "up"),
            "wifi_off": ("/sbin/wifi", "down"),
            "reboot": ("/sbin/reboot",),
        }
        self.run(*commands[name])


class Bot:
    def __init__(self, config, api, router, clock=time.monotonic):
        self.config, self.api, self.router, self.clock = config, api, router, clock
        self.pending = {}

    def authorized(self, user, chat):
        uid = user.get("id")
        return (type(uid) is int and uid in self.config.allowed_users
                and chat.get("type") == "private" and chat.get("id") == uid
                and not user.get("is_bot", False))

    def handle(self, update):
        if "callback_query" in update:
            self.callback(update["callback_query"])
            return
        message = update.get("message", {})
        user, chat = message.get("from", {}), message.get("chat", {})
        if not self.authorized(user, chat):
            return
        # Do not act on commands forwarded from another conversation.
        if "forward_origin" in message or "forward_date" in message:
            return
        # Old queued control messages must not trigger actions after reconnection.
        date = message.get("date")
        if type(date) is not int or abs(time.time() - date) > 120:
            return
        text = message.get("text", "").strip()
        if not text:
            return
        command = text.split()[0].split("@")[0]
        uid = user["id"]
        if command in ("/start", "/help"):
            self.api.send(uid, HELP)
        elif command == "/cancel":
            self.pending.pop(uid, None)
            self.api.send(uid, "Ожидающее действие отменено.")
        elif command in ("/status", "/clients", "/wifi"):
            self.query(uid, command[1:])
        elif command in ("/zapret2", "/zapret2_status", "/passwall2", "/passwall2_status"):
            self.query(uid, command[1:].split("_")[0])
        elif command[1:] in ACTION_LABELS and command.startswith("/"):
            action = command[1:]
            nonce = secrets.token_hex(12)
            self.pending[uid] = (nonce, action, self.clock() + 60)
            label = ACTION_LABELS[action]
            if action in SERVICE_ACTIONS:
                label += SERVICE_WARNING
            self.api.send(uid, label + " Подтверждение действует 60 секунд. Отмена: /cancel", {
                "inline_keyboard": [[{"text": "Подтвердить", "callback_data": "confirm:" + nonce}]]
            })
        else:
            self.api.send(uid, "Неизвестная команда. /help — справка.")

    def query(self, uid, name):
        try:
            if name in SERVICE_NAMES:
                text = self.router.service_status(name)
            else:
                text = getattr(self.router, name)()
        except (OSError, ValueError, subprocess.SubprocessError):
            LOG.warning("Router query failed: %s", name)
            text = "Не удалось получить данные. Проверьте системный журнал роутера и наличие ubus/wifi/init-скрипта сервиса."
        self.api.send(uid, text)

    def callback(self, query):
        message = query.get("message", {})
        user, chat = query.get("from", {}), message.get("chat", {})
        if not self.authorized(user, chat):
            return
        uid = user["id"]
        pending = self.pending.get(uid)
        data = query.get("data", "")
        if not pending or data != "confirm:" + pending[0] or self.clock() > pending[2]:
            self.api.call("answerCallbackQuery", callback_query_id=query["id"], text="Подтверждение недействительно или истекло.")
            return
        # Consume before any network request or side effect: never replay actions.
        self.pending.pop(uid, None)
        self.api.call("answerCallbackQuery", callback_query_id=query["id"], text="Подтверждено")
        action = pending[1]
        self.api.send(uid, "Выполняю: {}. Связь может временно прерваться.".format(action))
        LOG.info("Authorized action %s by user %s", action, uid)
        try:
            self.router.action(action)
        except (OSError, subprocess.SubprocessError):
            LOG.warning("Router action failed: %s", action)
            self.api.send(uid, "Команда завершилась ошибкой или превысила время ожидания. Проверьте состояние роутера и наличие init-скрипта сервиса. Не повторяйте команду вслепую.")
        else:
            if action != "reboot":
                self.api.send(uid, "Init-скрипт принял команду. Проверьте состояние через /%s." % SERVICE_ACTIONS[action][0]
                              if action in SERVICE_ACTIONS else "Команда выполнена.")


def main():
    logging.basicConfig(level=logging.INFO, format="%(name)s: %(levelname)s %(message)s")
    try:
        config = Config.load(os.environ.get("TGBO_CONFIG", "/etc/tgbo/config.json"))
    except (OSError, ValueError):
        LOG.error("Cannot load config; check JSON, token, allowed IDs and file permissions (600)")
        return 1
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    api = Telegram(config.token)
    bot = Bot(config, api, Router(config.zapret2_service))
    offset = None
    delay = 1
    # Telegram stores updates for up to 24 hours. Drop the queue at each startup.
    initialized = False
    while not stop.is_set():
        try:
            if not initialized:
                api.call("deleteWebhook", drop_pending_updates=True)
                initialized = True
                LOG.info("Bot started (private allowlisted users only)")
            updates = api.call("getUpdates", offset=offset, timeout=30,
                               allowed_updates=["message", "callback_query"])
            for update in updates:
                if stop.is_set():
                    break
                # Advance even if processing fails; never repeat a destructive action.
                offset = update["update_id"] + 1
                try:
                    bot.handle(update)
                except TelegramError as exc:
                    LOG.warning("Update response failed: %s", exc)
            delay = 1
        except TelegramError as exc:
            LOG.warning("%s; retry in %ss", exc, delay)
            stop.wait(delay)
            delay = min(delay * 2, 60)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
