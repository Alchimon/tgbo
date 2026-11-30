#!/bin/sh
# OpenWrt / BusyBox ash compatible. Fill in this block before running as root.
TG_TOKEN='REPLACE_WITH_BOTFATHER_TOKEN'
TG_ADMIN_ID='123456789'
PW_GLOBAL='@global[0]'
# Use a dedicated existing _shunt node: the bot WILL change its rule targets.
PW_SHUNT_NODE='REPLACE_SHUNT_SECTION'
PW_VPS_NODE='REPLACE_VPS_SECTION'
PW_RU_RULE='REPLACE_RU_RULE_SECTION'
PW_YOUTUBE_RULE='REPLACE_YOUTUBE_RULE_SECTION'
PW_TELEGRAM_RULE='REPLACE_TELEGRAM_RULE_SECTION'
# Modern Passwall2 uses node. For an older build: tcp_node and, if present, udp_node.
PW_NODE_OPTION='node'
PW_UDP_OPTION=''

set -eu
# Discovery must work before Python/packages, credentials, root checks or file writes.
discover_passwall2() {
    command -v uci >/dev/null 2>&1 || { echo 'Ошибка: uci не найден; запускайте --discover на OpenWrt.' >&2; return 1; }
    pw_show=$(uci -q show passwall2 2>/dev/null) || {
        echo 'Ошибка: не удалось прочитать Passwall2 через uci show passwall2.' >&2; return 1;
    }
    pw_changes=$(uci changes passwall2 2>/dev/null) || {
        echo 'Ошибка: не удалось проверить uci changes passwall2.' >&2; return 1;
    }
    pw_dirty=0
    [ -z "$pw_changes" ] || pw_dirty=1
    # Only the dirty flag, not potentially secret UCI changes, goes into argv.
    printf '%s\n' "$pw_show" | awk -v dirty="$pw_dirty" \
        -v configured_ru="$PW_RU_RULE" -v configured_yt="$PW_YOUTUBE_RULE" -v configured_tg="$PW_TELEGRAM_RULE" '
    function value(s, q) {
        q = sprintf("%c", 39)
        if (substr(s, 1, 1) == q && substr(s, length(s), 1) == q)
            return substr(s, 2, length(s) - 2)
        return s
    }
    function named(s) { return s ~ /^[A-Za-z0-9_]+$/ }
    function assign(key, s, q) {
        q = sprintf("%c", 39)
        printf "%s=%s%s%s\n", key, q, s, q
    }
    function problem(text) { issues[++issue_count] = text }
    function setting(s, key) { return props[s SUBSEP key] }
    function has(s, key) { return (s SUBSEP key) in props }
    {
        if (record_buffer == "" && $0 !~ /^passwall2\./) next
        record_buffer = record_buffer $0 "\n"
        for (pos = 1; pos <= length($0); pos++) {
            char = substr($0, pos, 1)
            if (escaped_char) escaped_char = 0
            else if (char == "\\" && !quote_open) escaped_char = 1
            else if (char == sprintf("%c", 39)) quote_open = !quote_open
        }
        if (quote_open || escaped_char) next
        record = record_buffer
        sub(/\n$/, "", record)
        record_buffer = ""
        eq = index(record, "=")
        if (!eq) next
        key = substr(record, 1, eq - 1)
        sub(/^passwall2\./, "", key)
        # Never evaluate UCI text or print raw values/remarks/proxy credentials.
        dot = index(key, ".")
        val = value(substr(record, eq + 1))
        if (dot) {
            s = substr(key, 1, dot - 1)
            option = substr(key, dot + 1)
            props[s SUBSEP option] = val
        } else if (key ~ /^[A-Za-z0-9_]+$/ || key ~ /^@[A-Za-z0-9_]+\[[0-9]+\]$/) {
            order[++count] = key
            types[key] = val
        }
    }
    END {
        print "Passwall2: read-only discovery (настройки не изменены)."
        print "# Выберите нужные варианты; не копируйте все альтернативы сразу."
        if (record_buffer != "") problem("Повреждённый многострочный вывод UCI; проверьте конфигурацию в LuCI.")
        if (dirty) problem("Есть несохранённые uci changes passwall2. В LuCI нажмите Сохранить и применить либо отмените изменения.")
        print "\n# Глобальные секции и реально существующие селекторы узлов:"
        for (i = 1; i <= count; i++) {
            s = order[i]
            if (types[s] != "global") continue
            globals++
            assign("PW_GLOBAL", s)
            if (has(s, "node")) {
                assign("PW_NODE_OPTION", "node")
                assign("PW_UDP_OPTION", "")
            }
            if (has(s, "tcp_node")) {
                assign("PW_NODE_OPTION", "tcp_node")
                assign("PW_UDP_OPTION", has(s, "udp_node") ? "udp_node" : "")
            }
            if (!has(s, "node") && !has(s, "tcp_node"))
                problem("В " s " нет node/tcp_node. Проверьте выбранный узел и версию Passwall2 в LuCI.")
            if (has(s, "node") && has(s, "tcp_node"))
                problem("В " s " есть node и tcp_node: уточните используемую схему вашей версии, выберите один PW_NODE_OPTION.")
            if (setting(s, "localhost_proxy") != "1" || setting(s, "client_proxy") != "1")
                problem("В " s " включите в LuCI проксирование самого роутера (localhost_proxy) и клиентов LAN (client_proxy).")
            if (setting(s, "enabled") != "1")
                problem("Passwall2 должен быть включён: в LuCI включите главный переключатель. Бот не отключает его.")
            if (setting(s, "socks_enabled") == "1")
                problem("В " s " выключите дополнительные SOCKS-службы в LuCI.")
        }
        if (!globals) problem("Глобальная секция не найдена. Проверьте установку и основную конфигурацию Passwall2 в LuCI.")
        print "\n# Shunt-узлы (protocol=_shunt):"
        for (i = 1; i <= count; i++) {
            s = order[i]
            if (types[s] != "nodes" || setting(s, "protocol") != "_shunt") continue
            if (!named(s)) { problem("Shunt " s " анонимный: установщику нужен именованный узел в LuCI."); continue }
            shunts++
            assign("PW_SHUNT_NODE", s)
        }
        if (!shunts) problem("Нет подходящего shunt-узла. Создайте отдельный узел разделения (_shunt) в LuCI.")
        print "\n# Обычные VPS-узлы (не виртуальные _shunt/_balancing и т.п.):"
        for (i = 1; i <= count; i++) {
            s = order[i]
            if (types[s] != "nodes" || setting(s, "protocol") ~ /^_/) continue
            if (!named(s)) { problem("VPS-узел " s " анонимный: установщику нужен именованный узел."); continue }
            vps++
            assign("PW_VPS_NODE", s)
        }
        if (!vps) problem("Нет обычного VPS-узла. Добавьте его в LuCI; исправность подключения discovery не проверяет.")
        print "\n# Все shunt_rules в исходном порядке UCI (это ID, не remarks):"
        for (i = 1; i <= count; i++) {
            s = order[i]
            if (types[s] == "acl_rule" && setting(s, "enabled") == "1")
                problem("Включён ACL " s ". Отключите правило в разделе контроля доступа Passwall2 в LuCI.")
            if (types[s] != "shunt_rules") continue
            if (named(s) && tolower(s " " setting(s, "remarks") " " setting(s, "domain_list")) ~ /telegram/) assign("PW_TELEGRAM_RULE", s)
            printf "# %d. %s\n", ++rule_count, s
            if (!named(s)) problem("Правило " s " анонимное: для PW_RU_RULE/PW_YOUTUBE_RULE нужны именованные секции.")
        }
        if (!rule_count) problem("Нет shunt_rules. Создайте в LuCI правила RU и YouTube.")
        for (i = 1; i <= count; i++) {
            shunt = order[i]
            if (types[shunt] != "nodes" || setting(shunt, "protocol") != "_shunt" || !named(shunt)) continue
            print "\n# Правила группы узла " shunt " (порядок внутри этой группы):"
            n = nr = ny = nt = 0
            ru = yt = tg = first = second = ""
            for (j = 1; j <= count; j++) {
                s = order[j]
                if (types[s] != "shunt_rules" || tolower(setting(s, "group")) != tolower(setting(shunt, "shunt_group"))) continue
                n++
                if (n == 1) first = s
                if (n == 2) second = s
                printf "# %d. %s\n", n, s
                if (!setting(s, "domain_list") && !setting(s, "ip_list"))
                    problem("Пустое правило " s " в группе " shunt ". Заполните доменный/IP-список в LuCI.")
                hint = tolower(s " " setting(s, "remarks") " " setting(s, "domain_list") " " setting(s, "ip_list"))
                if (named(configured_ru) && configured_ru !~ /^REPLACE/)
                    isru = (s == configured_ru)
                else
                    isru = (hint ~ /russia|росси|(^|[^a-z])ru([^a-z]|$)|xn--p1ai/)
                if (named(configured_yt) && configured_yt !~ /^REPLACE/)
                    isyt = (s == configured_yt)
                else
                    isyt = (hint ~ /youtube|youtu\.be|googlevideo|ytimg/)
                if (isru && named(s)) { nr++; ru = s }
                if (isyt && named(s)) { ny++; yt = s }
                istg = (named(configured_tg) && configured_tg !~ /^REPLACE/) ? (s == configured_tg) : (hint ~ /telegram/)
                if (istg && named(s)) { nt++; tg = s }
            }
            if (nt == 1) {
                assign("PW_TELEGRAM_RULE", tg)
                if (!index(setting(tg, "domain_list"), "domain:telegram.org"))
                    problem("В Telegram-правило " tg " добавьте domain:telegram.org в LuCI.")
                target = setting(shunt, tg)
                if (types[target] != "nodes" || setting(target, "protocol") ~ /^_/)
                    problem("В узле " shunt " направьте правило Telegram " tg " на обычный VPS-узел до установки.")
            } else problem("В группе " shunt " выберите отдельное правило Telegram для PW_TELEGRAM_RULE; добавьте domain:telegram.org и назначьте VPS в LuCI.")
            if (nr == 1 && ny == 1 && ru != yt) {
                print "# Кандидаты по заданным ID или эвристике имени/remarks/списков; проверьте содержание в LuCI."
                assign("PW_RU_RULE", ru)
                assign("PW_YOUTUBE_RULE", yt)
                if (!index(setting(yt, "domain_list"), "domain:youtube.com"))
                    problem("В правило " yt " добавьте domain:youtube.com для прямых тестов.")
                if (!index(setting(ru, "domain_list"), "domain:ru") && !index(setting(ru, "domain_list"), "domain:ya.ru"))
                    problem("В правило " ru " добавьте domain:ru либо domain:ya.ru.")
                if (first != ru || second != yt)
                    problem("Неверный порядок в группе " shunt ": в LuCI поставьте " ru " (RU) первым, " yt " (YouTube) вторым.")
            } else {
                problem("Группа " shunt ": роли RU/YouTube не определены однозначно. Проверьте списки в LuCI, задайте PW_RU_RULE/PW_YOUTUBE_RULE и повторите --discover. RU должен быть первым, YouTube вторым.")
            }
        }
        print "\n# Проблемы и проверки перед установкой:"
        if (!issue_count) print "Явных блокировок не найдено. Проверьте смысл RU/YouTube-правил и выбранный VPS; это не тест сети."
        for (i = 1; i <= issue_count; i++) print "- " issues[i]
        print "\n# Discovery не устанавливает пакеты, не проверяет токен, не запускает службы и не изменяет UCI/файлы."
    }'
}

case "${1-}" in
    --rollback) [ "$#" -eq 1 ] || exit 2 ;;
    --discover)
        [ "$#" -eq 1 ] || { echo 'Usage: sh install-zapret-bot.sh [--discover|--rollback]' >&2; exit 2; }
        discover_passwall2
        exit $?
        ;;
    '') [ "$#" -eq 0 ] || { echo 'Usage: sh install-zapret-bot.sh [--discover|--rollback]' >&2; exit 2; } ;;
    *) echo 'Usage: sh install-zapret-bot.sh [--discover|--rollback]' >&2; exit 2 ;;
esac

# Offline rollback is separate from bot actions: it may restore a pre-existing disabled service.
SNAPSHOT=/etc/zapret_bot/pre_install_snapshot
shell_safe_parents() {
    parent=${1%/*}
    while [ -n "$parent" ]; do
        [ ! -L "$parent" ] || { echo "Refusing parent symlink: $parent" >&2; return 1; }
        [ "$parent" != / ] || break
        parent=${parent%/*}
    done
}
snapshot_paths() {
    printf '%s\n' etc/config/passwall2 etc/config/dhcp etc/config/firewall etc/config/system opt/zapret2/config \
        opt/zapret2/ipset/zapret-hosts-user-exclude.txt etc/sysupgrade.conf \
        root/rollback-pre-bot.sh root/zapret_bot.py root/zapret_bot.py.new etc/init.d/zapret_bot etc/zapret_bot/config.json etc/zapret_bot/config.new
}
make_snapshot() {
    [ ! -L /etc/zapret_bot ] || { echo 'Unsafe config directory.' >&2; return 1; }
    mkdir -p /etc/zapret_bot
    chown root:root /etc/zapret_bot
    chmod 700 /etc/zapret_bot
    if [ -e "$SNAPSHOT" ] || [ -L "$SNAPSHOT" ]; then
        [ ! -L "$SNAPSHOT" ] && [ -f "$SNAPSHOT/complete" ] || {
            echo 'Incomplete/unsafe pre-install snapshot; inspect it locally before retrying.' >&2; return 1;
        }
        return 0
    fi
    stage=/etc/zapret_bot/.pre_install_snapshot.new
    [ ! -e "$stage" ] && [ ! -L "$stage" ] || { echo 'Snapshot staging exists; inspect locally.' >&2; return 1; }
    mkdir -m 700 "$stage"
    mkdir "$stage/files"
    snapshot_paths | while IFS= read -r rel; do
        shell_safe_parents "/$rel" || exit 1
        if [ -L "/$rel" ]; then
            echo "Refusing symlink snapshot source: /$rel" >&2
            exit 1
        elif [ -f "/$rel" ]; then
            mkdir -p "$stage/files/$(dirname "$rel")" || exit 1
            cp -p "/$rel" "$stage/files/$rel" || exit 1
        else
            printf '%s\n' "$rel" >> "$stage/absent" || exit 1
        fi
    done || { echo 'Snapshot failed; installation not started.' >&2; return 1; }
    if command -v opkg >/dev/null 2>&1; then
        opkg list-installed > "$stage/packages.txt" || return 1
    elif command -v apk >/dev/null 2>&1; then
        apk info > "$stage/packages.txt" || return 1
    else
        printf '%s\n' 'No supported package manager found' > "$stage/packages.txt"
    fi
    for name in passwall2 zapret2 zapret_bot tgbo dnsmasq firewall; do
        if [ -x "/etc/init.d/$name" ]; then
            # firewall is a oneshot, not a daemon: `running` cannot describe its rules.
            if [ "$name" != firewall ]; then
                if "/etc/init.d/$name" running >/dev/null 2>&1; then
                    printf '%s\n' running > "$stage/$name.runtime"
                else
                    printf '%s\n' stopped > "$stage/$name.runtime"
                fi
            fi
            if "/etc/init.d/$name" enabled >/dev/null 2>&1; then
                printf '%s\n' enabled > "$stage/$name.boot"
            else
                printf '%s\n' disabled > "$stage/$name.boot"
            fi
        fi
    done
    sync
    printf '%s\n' 'v2: configs + package inventory + service boot/runtime states' > "$stage/complete"
    mv "$stage" "$SNAPSHOT"
    sync
}
rollback_snapshot() {
    [ "$(id -u)" = 0 ] || { echo 'Run rollback as root.' >&2; return 1; }
    [ ! -L "$SNAPSHOT" ] && [ -f "$SNAPSHOT/complete" ] || { echo 'No complete snapshot.' >&2; return 1; }
    # Validate every snapshot source before touching live files.
    snapshot_paths | while IFS= read -r rel; do
        shell_safe_parents "/$rel" && shell_safe_parents "$SNAPSHOT/files/$rel" || exit 1
        if [ -L "/$rel" ] || [ -L "$SNAPSHOT/files/$rel" ]; then
            echo "Refusing rollback symlink: $rel" >&2; exit 1
        fi
        if [ ! -f "$SNAPSHOT/files/$rel" ] && ! grep -qxF "$rel" "$SNAPSHOT/absent" 2>/dev/null; then
            echo "Snapshot missing: $rel" >&2; exit 1
        fi
    done || return 1
    if [ -x /etc/init.d/zapret_bot ]; then
        /etc/init.d/zapret_bot stop
        /etc/init.d/zapret_bot disable
    fi
    snapshot_paths | while IFS= read -r rel; do
        if [ -f "$SNAPSHOT/files/$rel" ]; then
            [ ! -e "/$rel.rollback-new" ] && [ ! -L "/$rel.rollback-new" ] || exit 1
            cp -p "$SNAPSHOT/files/$rel" "/$rel.rollback-new" || exit 1
            mv -f "/$rel.rollback-new" "/$rel" || exit 1
        else
            rm -f "/$rel" || exit 1
        fi
    done || { echo 'Partial rollback; inspect configs locally.' >&2; return 1; }
    failed=0
    for name in firewall dnsmasq passwall2 zapret2 tgbo zapret_bot; do
        [ -f "$SNAPSHOT/$name.boot" ] || continue
        if grep -qx enabled "$SNAPSHOT/$name.boot"; then
            "/etc/init.d/$name" enable || failed=1
        else
            "/etc/init.d/$name" disable || failed=1
        fi
        if [ "$name" = firewall ]; then
            # Rebuild the restored policy; never turn off firewall based on daemon status.
            "/etc/init.d/$name" restart || failed=1
        elif [ -f "$SNAPSHOT/$name.runtime" ]; then
            if grep -qx running "$SNAPSHOT/$name.runtime"; then
                "/etc/init.d/$name" restart || failed=1
            else
                "/etc/init.d/$name" stop || failed=1
            fi
        elif grep -qx enabled "$SNAPSHOT/$name.boot"; then
            "/etc/init.d/$name" restart || failed=1
        else
            "/etc/init.d/$name" stop || failed=1
        fi
    done
    if [ "$failed" -ne 0 ]; then
        echo 'Files restored; some service commands failed. Check locally.' >&2; return 1
    fi
    echo 'Pre-install config files and boot states restored; snapshot kept. Packages remain installed.'
}
write_rollback_script() {
    [ ! -L /root/rollback-pre-bot.sh ] && [ ! -e /root/rollback-pre-bot.sh.new ] && [ ! -L /root/rollback-pre-bot.sh.new ] || return 1
    {
        printf '%s\n' '#!/bin/sh' 'set -eu' 'umask 077'
        sed -n '/^SNAPSHOT=/,/^write_rollback_script() {/p' "$0" | sed '$d'
        printf '%s\n' 'if [ "${1-}" = --from-bot ]; then sleep 2; fi' 'rollback_snapshot'
    } > /root/rollback-pre-bot.sh.new
    sh -n /root/rollback-pre-bot.sh.new
    grep -q '^rollback_snapshot() {' /root/rollback-pre-bot.sh.new
    chmod 700 /root/rollback-pre-bot.sh.new
    mv -f /root/rollback-pre-bot.sh.new /root/rollback-pre-bot.sh
}
if [ "${1-}" = --rollback ]; then
    rollback_snapshot
    exit $?
fi
umask 077
[ "$(id -u)" = 0 ] || { echo 'Run as root.' >&2; exit 1; }
# Existing credentials/settings win over edited or placeholder installer variables.
EXISTING_CONFIG=0
if [ -e /etc/zapret_bot/config.json ] || [ -L /etc/zapret_bot/config.json ]; then
    shell_safe_parents /etc/zapret_bot/config.json
    [ -f /etc/zapret_bot/config.json ] && [ ! -L /etc/zapret_bot/config.json ] || {
        echo 'Unsafe existing config.json; refusing to replace it.' >&2; exit 1;
    }
    EXISTING_CONFIG=1
    echo 'Update: preserving existing config.json and first snapshot.'
else
    case "$TG_TOKEN $PW_SHUNT_NODE $PW_VPS_NODE $PW_RU_RULE $PW_YOUTUBE_RULE $PW_TELEGRAM_RULE" in
        *REPLACE*) echo 'Fill in TG_TOKEN and Passwall2 section names at the top first.' >&2; exit 1 ;;
    esac
    case "$TG_ADMIN_ID" in ''|*[!0-9]*) echo 'TG_ADMIN_ID must be numeric.' >&2; exit 1 ;; esac
    [ "$TG_ADMIN_ID" -gt 0 ] || exit 1
fi
for path in /etc/init.d/zapret2 /etc/init.d/passwall2; do
    [ -x "$path" ] || { echo "Missing executable: $path" >&2; exit 1; }
done
[ -f /opt/zapret2/config ] || { echo 'Missing /opt/zapret2/config' >&2; exit 1; }
command -v uci >/dev/null || { echo 'uci is required.' >&2; exit 1; }
command -v gzip >/dev/null || { echo 'BusyBox gzip is required.' >&2; exit 1; }
for config in passwall2 dhcp firewall; do
    changes=$(uci changes "$config") || exit 1
    [ -z "$changes" ] || { echo "Save or revert pending UCI changes for $config in LuCI first." >&2; exit 1; }
done

make_snapshot
write_rollback_script
[ ! -L /etc/sysupgrade.conf ] || exit 1
touch /etc/sysupgrade.conf
for path in /root/rollback-pre-bot.sh /etc/zapret_bot/; do
    grep -qxF "$path" /etc/sysupgrade.conf || printf '%s\n' "$path" >> /etc/sysupgrade.conf
done

# Avoid package refresh/downloads during a code-only update with usable dependencies.
if [ "$EXISTING_CONFIG" -eq 1 ] && command -v curl >/dev/null 2>&1 && \
    python3 -c 'import urllib.request, json, subprocess, time, re, os, tarfile, shutil; assert hasattr(urllib.request, "HTTPSHandler")' >/dev/null 2>&1; then
    echo 'Update: existing Python/HTTPS/curl dependencies are usable; skipping package manager.'
else
    if command -v opkg >/dev/null 2>&1; then
        opkg update
        opkg install python3-light python3-urllib ca-bundle curl
        # OpenWrt releases name their Python SSL module differently.
        if opkg info python3-ssl 2>/dev/null | grep -q '^Package: python3-ssl$'; then
            opkg install python3-ssl
        else
            opkg install python3-openssl
        fi
    elif command -v apk >/dev/null 2>&1; then
        apk update
        apk add python3-light python3-urllib ca-bundle curl
        if apk search -x python3-ssl | grep -q '^python3-ssl-'; then
            apk add python3-ssl
        else
            apk add python3-openssl
        fi
    else
        echo 'Neither opkg nor apk found.' >&2
        exit 1
    fi
    python3 -c 'import urllib.request, json, subprocess, time, re, os, tarfile, shutil; assert hasattr(urllib.request, "HTTPSHandler")' || {
        echo 'Python HTTPS modules missing. Check packages for your OpenWrt release.' >&2; exit 1;
    }

fi

# Refuse a symlink at the private configuration directory.
[ ! -L /etc/zapret_bot ] || { echo '/etc/zapret_bot must not be a symlink.' >&2; exit 1; }
mkdir -p /etc/zapret_bot /opt/zapret2/ipset
chown root:root /etc/zapret_bot
chmod 700 /etc/zapret_bot
# CONFIG_PREPARE_BEGIN: updates must never generate or replace credentials.
if [ "$EXISTING_CONFIG" -eq 0 ]; then
rm -f /etc/zapret_bot/config.new
printf '%s\n' "$TG_TOKEN" "$TG_ADMIN_ID" "$PW_GLOBAL" "$PW_SHUNT_NODE" "$PW_VPS_NODE" \
    "$PW_RU_RULE" "$PW_YOUTUBE_RULE" "$PW_TELEGRAM_RULE" "$PW_NODE_OPTION" "$PW_UDP_OPTION" |
python3 -c '
import json
values = open("/dev/stdin").read().splitlines()
keys = ["token", "admin", "global", "shunt", "vps", "ru_rule", "yt_rule", "tg_rule", "node_option", "udp_option"]
assert len(values) == len(keys), "Invalid configuration fields"
data = dict(zip(keys, values)); data["admin"] = int(data["admin"])
with open("/etc/zapret_bot/config.new", "w") as output:
    json.dump(data, output)
'
fi
# CONFIG_PREPARE_END
# Install to a staging file first. No running instance is changed until validation succeeds.
rm -f /root/zapret_bot.py.new
cat > /root/zapret_bot.py.new <<'PYTHON_BOT'
#!/usr/bin/python3
"""On-demand OpenWrt hybrid controller. No background probes or workers."""
import json
import os
import re
import subprocess
import time
import urllib.request
import urllib.error

CONFIG = '/etc/zapret_bot/config.json'
ZCONFIG = '/opt/zapret2/config'
EXCLUDE = '/opt/zapret2/ipset/zapret-hosts-user-exclude.txt'
PWCONFIG = '/etc/config/passwall2'
PW = '/etc/init.d/passwall2'
ZAP = '/etc/init.d/zapret2'
WORK = '/tmp/restore_check'
BACKUP = '/tmp/zapret_bot_backup'
LOCK = '/var/lock/zapret_bot.lock'
ROLLBACK = '/root/rollback-pre-bot.sh'
LIMIT = 2 * 1024 * 1024
EXPANDED_LIMIT = 8 * 1024 * 1024
CHUNK = 32768
ROOT = '/'  # fixed in production; isolated filesystem root in tests
FILES = ('etc/config/passwall2', 'etc/config/dhcp', 'etc/config/firewall',
         'opt/zapret2/config', 'opt/zapret2/ipset/zapret-hosts-user-exclude.txt',
         'etc/zapret_bot/config.json', 'etc/sysupgrade.conf')
REQUIRED = ('ru', 'su', 'xn--p1ai', 'vk.com', 'yandex.net', 'telegram.org')
BASE = 'fake:blob=fake_default_tls:'
TAIL = ':tls_mod=rnd,dupsid,padencap:repeats=1'
STRATEGIES = [('TTL 3', BASE + 'ip_ttl=3' + TAIL), ('TTL 4', BASE + 'ip_ttl=4' + TAIL),
              ('TTL 2', BASE + 'ip_ttl=2' + TAIL), ('AutoTTL -1', BASE + 'ip_autottl=-1,3-20' + TAIL)]
MODES = {'1': 'Гибрид: YouTube → Zapret2', '2': 'Резерв: YouTube → VPS'}
OPT = re.compile(r'''^NFQWS2_OPT=(?:"[^"]*"|'[^']*'|[^\n"']*)(?=[ \t]*(?:\n|$))''', re.M)


class Failure(Exception):
    pass


def run(args, timeout=60, check=True, data=None, quiet=False):
    try:
        p = subprocess.run(args, input=data, stdout=subprocess.DEVNULL if quiet else subprocess.PIPE,
                           stderr=subprocess.DEVNULL if quiet else subprocess.PIPE, timeout=timeout, text=True)
    except (OSError, subprocess.SubprocessError):
        raise Failure('Команда недоступна или таймаут. Проверьте локальный журнал.') from None
    if check and p.returncode:
        raise Failure('Ошибка системной команды. Проверьте локальный журнал.')
    return p


def read(path):
    with open(path) as f:
        return f.read()


def atomic_bytes(path, data):
    safe_parents(path)
    # O_EXCL/O_NOFOLLOW avoids following a planted temporary symlink.
    tmp = path + '.bot-new'
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.lexists(tmp):
            os.unlink(tmp)


def atomic(path, text):
    atomic_bytes(path, text.encode())


def clean(path):
    import shutil
    if os.path.islink(path):
        os.unlink(path)
    elif os.path.exists(path):
        shutil.rmtree(path)


def private_dir(path):
    # Never take over an existing /tmp directory owned by another user.
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        st = os.lstat(path)
        if os.path.islink(path) or not os.path.isdir(path) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise Failure('Небезопасный временный каталог.')


def service(path, verb):
    if path == PW and verb != 'restart':
        raise Failure('Passwall2 разрешено только перезапускать.')
    return run([path, verb], timeout=90)


def firewall_backend():
    import shutil
    return shutil.which('fw4')


def firewall_check(fw4):
    if fw4:
        run([fw4, 'check'], timeout=15)


def firewall_reload(fw4):
    if fw4:
        run([fw4, 'reload'], timeout=30)
    else:
        run(['/etc/init.d/firewall', 'reload'], timeout=30)


def validate_settings(c):
    if not re.fullmatch(r'[0-9]+:[A-Za-z0-9_-]+', c['token']) or type(c['admin']) is not int or c['admin'] <= 0:
        raise Failure('Проверьте токен и ADMIN_ID.')
    ids = ('shunt', 'vps', 'ru_rule', 'yt_rule', 'tg_rule')
    if any(not re.fullmatch(r'[A-Za-z0-9_]+', c[k]) for k in ids) or len({c[k] for k in ids}) != 5:
        raise Failure('Нужны различные именованные UCI-секции shunt/VPS/RU/YouTube/Telegram.')
    if not re.fullmatch(r'(?:[A-Za-z0-9_]+|@global\[[0-9]+\])', c['global']):
        raise Failure('Некорректная глобальная секция.')
    if c['node_option'] not in ('node', 'tcp_node') or c['udp_option'] not in ('', 'udp_node'):
        raise Failure('Некорректные селекторы узлов.')


def uci_records(text):
    # Single pass: UCI values can contain literal newlines and escaped apostrophes.
    start, quoted, escaped = 0, False, False
    for i, char in enumerate(text):
        if escaped:
            escaped = False
        elif char == "\\" and not quoted:
            escaped = True
        elif char == "'":
            quoted = not quoted
        elif char == '\n' and not quoted:
            yield text[start:i]
            start = i + 1
    if quoted or escaped:
        raise Failure('Повреждённый вывод UCI.')
    if start < len(text):
        yield text[start:]


def decode_uci_value(value):
    # libuci emits single-quoted words, with backslash escapes outside quotes.
    words, word = [], []
    quoted = escaped = started = False
    for char in value:
        if escaped:
            word.append(char)
            escaped = False
            started = True
        elif char == "\\" and not quoted:
            escaped = True
        elif char == "'":
            quoted = not quoted
            started = True
        elif char.isspace() and not quoted:
            if started:
                words.append(''.join(word))
                word, started = [], False
        elif char == '"' and not quoted:
            raise Failure('Неожиданная кавычка в выводе UCI.')
        else:
            word.append(char)
            started = True
    if quoted or escaped:
        raise Failure('Повреждённое значение UCI.')
    if started:
        words.append(''.join(word))
    return '\n'.join(words)


class UCI:
    """One UCI process per read, including multiline/list values without eval."""
    def __init__(self, text, package='passwall2'):
        prefix = package + '.'
        self.types, self.values = {}, {}
        try:
            for line in uci_records(text):
                if not line.startswith(prefix) or '=' not in line:
                    continue
                key, _, value = line[len(prefix):].partition('=')
                value = decode_uci_value(value)
                (self.values if '.' in key else self.types)[key] = value
        except ValueError:
            raise Failure('Некорректный вывод UCI.') from None

    def get(self, key):
        return self.values.get(key, '')

    @classmethod
    def load(cls, directory=None):
        args = ['uci'] + (['-c', directory] if directory else [])
        return cls(run(args + ['-q', 'show', 'passwall2']).stdout)


def contains_domains(text, domains):
    # Fail closed for probes: require explicit suffix rules, not unverifiable geosite tags.
    tokens = {token for line in text.splitlines() if not line.lstrip().startswith("#") for token in line.split("#", 1)[0].split()}
    return any('domain:' + d in tokens for d in domains)


def policy(c, u):
    g, s = c['global'], c['shunt']
    if u.types.get(g) != 'global' or u.get(g + '.enabled') != '1':
        raise Failure('Passwall2 должен быть включён в LuCI (enabled=1).')
    if u.types.get(s) != 'nodes' or u.get(s + '.protocol') != '_shunt':
        raise Failure('Неверный shunt-узел.')
    if u.types.get(c['vps']) != 'nodes' or u.get(c['vps'] + '.protocol').startswith('_'):
        raise Failure('Нужен обычный VPS-узел.')
    for opt in (c['node_option'], c['udp_option']):
        if opt and u.get(g + '.' + opt) != s:
            raise Failure('В LuCI выберите указанный shunt-узел для роутера и LAN.')
    if any(u.get(g + '.' + k) != '1' for k in ('localhost_proxy', 'client_proxy')):
        raise Failure('Включите localhost_proxy/client_proxy в LuCI.')
    if u.get(g + '.socks_enabled') == '1' or any(u.get(k + '.enabled') == '1' for k, t in u.types.items() if t == 'acl_rule'):
        raise Failure('Активные ACL/SOCKS могут переопределить маршрут. Отключите их в LuCI.')
    group = u.get(s + '.shunt_group').lower()
    selected = [k for k, t in u.types.items() if t == 'shunt_rules' and u.get(k + '.group').lower() == group]
    if selected[:2] != [c['ru_rule'], c['yt_rule']] or c['tg_rule'] not in selected:
        raise Failure('В группе нужны RU первым, YouTube вторым и отдельное правило Telegram.')
    if not contains_domains(u.get(c['yt_rule'] + '.domain_list'), ('youtube.com',)):
        raise Failure('Добавьте domain:youtube.com в правило YouTube для безопасных прямых тестов.')
    if not contains_domains(u.get(c['ru_rule'] + '.domain_list'), ('ru', 'ya.ru')):
        raise Failure('Добавьте domain:ru или domain:ya.ru в RU-правило.')
    if not contains_domains(u.get(c['tg_rule'] + '.domain_list'), ('telegram.org',)):
        raise Failure('Добавьте domain:telegram.org в отдельное правило Telegram.')
    for rule in (c['ru_rule'], c['yt_rule'], c['tg_rule']):
        if any(u.get(rule + '.' + key).strip() for key in ('source', 'sourcePort', 'port', 'inbound', 'protocol')) or u.get(rule + '.network') not in ('', 'tcp,udp'):
            raise Failure('RU/YouTube/Telegram должны быть без ограничений source/port/inbound/protocol/network, иначе прямой тест небезопасен.')
    if any(not re.fullmatch(r'[A-Za-z0-9_]+', k) for k in selected):
        raise Failure('Нужны именованные shunt_rules.')
    return selected


def safe_live(c):
    u = UCI.load()
    selected = policy(c, u)
    if u.get(c['shunt'] + '.' + c['tg_rule']) != c['vps']:
        raise Failure('Сначала направьте Telegram на VPS в LuCI: бот не рискует собственным каналом.')
    return u, selected


def no_pending_uci(package='passwall2'):
    if package not in ('passwall2', 'firewall', 'dhcp'):
        raise Failure('Недопустимый пакет UCI.')
    if run(['uci', 'changes', package]).stdout.strip():
        raise Failure('Сохраните или отмените несохранённые изменения ' + package + ' в LuCI.')


def strategy_index(text):
    m = OPT.search(text)
    active = re.findall(r'--lua-desync=([^\s"\']+)', m.group()) if m else []
    return next((i for i, (_, v) in enumerate(STRATEGIES) if active == [v]), None)


def strategy_config(text, index):
    if not 0 <= index < len(STRATEGIES) or len(OPT.findall(text)) != 1 or len(re.findall('^NFQWS2_OPT=', text, re.M)) != 1:
        raise Failure('Неоднозначный NFQWS2_OPT или неизвестная стратегия.')
    for key, value in (('MODE_FILTER', 'none'), ('NFQWS2_PORTS_UDP', '')):
        found = re.findall('^' + key + '=([^\n]*)', text, re.M)
        if len(found) != 1 or found[0].strip().strip("\"'") != value:
            raise Failure('Требуется ' + key + '=' + value)
    for key, value in (('NFQWS2_ENABLE', '1'), ('NFQWS2_PORTS_TCP', '443')):
        if len(re.findall('^' + key + '=.*$', text, re.M)) != 1:
            raise Failure('Нужен один параметр ' + key)
        text = re.sub('^' + key + '=.*$', key + '=' + value, text, flags=re.M)
    profile = ('NFQWS2_OPT="\n--filter-tcp=443 --filter-l7=tls --hostlist-exclude=' + EXCLUDE +
               ' --payload=tls_client_hello --lua-desync=' + STRATEGIES[index][1] + '\n"')
    return OPT.sub(lambda _: profile, text)


def ensure_exclusions():
    try:
        text = read(EXCLUDE)
    except FileNotFoundError:
        text = ''
    entries = set(text.splitlines())
    extra = [d for d in REQUIRED if d not in entries]
    if extra:
        atomic(EXCLUDE, text.rstrip() + '\n' + '\n'.join(extra) + '\n')


def check_direct_firewall():
    # Do not trust UCI/restart exit=0: inspect the currently installed nft rules.
    try:
        rules = json.loads(run(['nft', '-j', '-t', 'list', 'table', 'inet', 'passwall2']).stdout)['nftables']
    except (KeyError, TypeError, ValueError):
        raise Failure('Не удалось проверить активные правила nftables Passwall2.') from None
    chains, paths, found_set = set(), 0, False
    for item in rules:
        definition = item.get('set', {})
        if definition.get('name') == 'psw2_direct':
            found_set = definition.get('type') == 'ipv4_addr' and 'timeout' in definition.get('flags', [])
        chain = item.get('chain', {})
        if chain.get('hook') == 'output':
            if chain.get('name') not in ('mangle_output', 'nat_output'):
                raise Failure('Неподдерживаемая output-цепочка Passwall2: тест запрещён.')
            chains.add(chain['name'])
        rule = item.get('rule', {})
        if rule.get('chain') not in ('mangle_output', 'nat_output'):
            continue
        expressions = rule.get('expr', [])
        if any(e.get('match', {}).get('left', {}).get('payload', {}).get('protocol') == 'ip6' or
               (e.get('match', {}).get('left') == {'meta': {'key': 'nfproto'}} and e['match'].get('right') == 'ipv6' and e['match'].get('op') == '==') for e in expressions):
            continue  # curl is forced IPv4
        guarded = any(e.get('match') == {'op': '!=', 'left': {'payload': {'protocol': 'ip', 'field': 'daddr'}},
                                        'right': '@psw2_direct'} for e in expressions)
        dns_only = any(e.get('match', {}).get('op') == '==' and e['match'].get('right') == 53 and
                       e['match'].get('left', {}).get('payload', {}).get('field') == 'dport' for e in expressions)
        transfers = [e for e in expressions if any(k in e for k in ('jump', 'goto', 'redirect', 'dnat', 'tproxy', 'mangle'))]
        if transfers and not guarded and not dns_only:
            raise Failure('Output Passwall2 не подтверждает обход psw2_direct: curl запрещён.')
        if transfers and guarded:
            paths += 1
    if chains != {'mangle_output', 'nat_output'} or not paths or not found_set:
        raise Failure('Для безопасных тестов нужна поддерживаемая nftables-схема Passwall2 с psw2_direct.')


def probe_address(host):
    # nslookup is a BusyBox applet. Ignore resolver's own Address before Name.
    answer = run(['nslookup', host], timeout=5).stdout
    named = False
    for line in answer.splitlines():
        if re.match(r'^Name:\s*', line):
            named = True
        if not named:
            continue
        match = re.match(r'^Address(?:\s+\d+)?:\s*(\d+\.\d+\.\d+\.\d+)(?:\s|$)', line)
        if not match:
            continue
        ip = match[1]
        octets = [int(v) for v in ip.split('.')]
        a, b, _, _ = octets
        if (any(v > 255 for v in octets) or a in (0, 10, 127) or a >= 224 or
                (a == 100 and 64 <= b <= 127) or (a == 169 and b == 254) or
                (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) or
                (a == 198 and b in (18, 19))):
            continue
        return ip
    raise Failure('Нет публичного IPv4 для Direct-теста (возможен FakeIP). Curl не запущен.')


def verify_direct_element(ip):
    # A pre-existing dynamic element must not expire halfway through the probe.
    text = run(['nft', '-j', 'get', 'element', 'inet', 'passwall2', 'psw2_direct', '{', ip, '}']).stdout
    try:
        objects = json.loads(text)['nftables']
        elements = [entry['element']['elem'] for entry in objects if 'element' in entry]
        if not elements or not all(elements):
            raise ValueError()
        stack = list(elements)
        while stack:
            obj = stack.pop()
            if isinstance(obj, list):
                stack.extend(obj)
            elif isinstance(obj, dict):
                if 'expires' in obj and (not isinstance(obj['expires'], (int, float)) or obj['expires'] < 8000):
                    raise ValueError()
                if obj.get('timeout') and 'expires' not in obj:
                    raise ValueError()
                stack.extend(obj.values())
    except (KeyError, TypeError, ValueError):
        raise Failure('Direct-элемент не подтверждён или скоро истечёт; curl не запущен.') from None


def probe(c, host):
    if host not in ('www.youtube.com', 'ya.ru'):
        raise Failure('Неизвестный адрес теста.')
    u, _ = safe_live(c)
    if u.get(c['shunt'] + '.default_node') != '_direct' or u.get(c['shunt'] + '.' + c['yt_rule']) != '_direct' or u.get(c['shunt'] + '.' + c['ru_rule']) != '_direct':
        raise Failure('Прямые проверки запрещены: сначала включите гибридный режим.')
    exclusions = set(read(EXCLUDE).splitlines())
    if '--hostlist-exclude=' + EXCLUDE not in read(ZCONFIG) or any(d not in exclusions for d in REQUIRED):
        raise Failure('Не настроены обязательные исключения Zapret2.')
    check_direct_firewall()
    ip = probe_address(host)
    element = ['inet', 'passwall2', 'psw2_direct', '{', ip, '}']
    owned = False
    try:
        if run(['nft', 'get', 'element'] + element, check=False).returncode:
            # Exclusive create: never overwrite/delete a pre-existing user's element.
            run(['nft', 'create', 'element', 'inet', 'passwall2', 'psw2_direct', '{', ip, 'timeout', '15s', '}'])
            owned = True
        check_direct_firewall()
        verify_direct_element(ip)
        # Pin this IP: DNS changes, proxy env/config and redirects cannot move the curl to VPS.
        # -q MUST be first: ignore ~/.curlrc (proxy, location, insecure, retry, ...).
        p = run(['curl', '-q', '-4', '--noproxy', '*', '--proxy', '', '--proto', '=https',
                 '--resolve', host + ':443:' + ip, '-sS', '-o', '/dev/null',
                 '--connect-timeout', '3', '--max-time', '4', '-w', '%{http_code}|%{time_total}|%{speed_download}',
                 'https://' + host], timeout=6, check=False)
    finally:
        if owned:
            # The short kernel timeout also bounds leftovers after SIGKILL/power loss.
            run(['nft', 'delete', 'element'] + element, check=False)
    parts = p.stdout.strip().split('|')
    ok = p.returncode == 0 and len(parts) == 3 and parts[0].isdigit() and 200 <= int(parts[0]) < 300
    return ok, ('HTTP %s; %s с; %s байт/с; curl=%s' % (*parts, p.returncode) if len(parts) == 3 else 'Ошибка curl')


class Controller:
    def __init__(self, c):
        validate_settings(c)
        self.c = c

    def configured_mode(self, u=None):
        try:
            u = u or UCI.load()
            selected = policy(self.c, u)
            s = self.c['shunt']
            if u.get(s + '.default_node') != '_direct':
                return None
            for k in selected:
                expected = '_direct' if k == self.c['ru_rule'] else self.c['vps']
                if k != self.c['yt_rule'] and u.get(s + '.' + k) != expected:
                    return None
            return {'_direct': '1', self.c['vps']: '2'}.get(u.get(s + '.' + self.c['yt_rule']))
        except Failure:
            return None

    def apply_mode(self, mode):
        if mode not in MODES:
            raise Failure('Доступны только гибрид и резерв; отключение Passwall2 запрещено.')
        u, selected = safe_live(self.c)
        no_pending_uci()
        old = read(PWCONFIG)
        s = self.c['shunt']
        changes = {s + '.default_node': '_direct'}
        for k in selected:
            changes[s + '.' + k] = '_direct' if k == self.c['ru_rule'] or (k == self.c['yt_rule'] and mode == '1') else self.c['vps']
        batch = ''.join('set passwall2.' + k + '=' + v + '\n' for k, v in changes.items()) + 'commit passwall2\n'
        if all(u.get(k) == v for k, v in changes.items()):
            if mode == '1':
                self.start_zapret()
            return
        try:
            run(['uci', 'batch'], data=batch)
            service(PW, 'restart')
            if mode == '1':
                self.start_zapret()
        except Exception:
            run(['uci', 'revert', 'passwall2'], check=False)
            atomic(PWCONFIG, old)  # old was validated with enabled=1
            try:
                service(PW, 'restart')
            except Failure:
                pass
            raise Failure('Ошибка переключения. UCI восстановлен; Passwall2 не отключался командой stop. Проверьте службы.') from None

    def start_zapret(self):
        old = read(ZCONFIG)
        i = strategy_index(old)
        new = strategy_config(old, i if i is not None else 0)
        ensure_exclusions()
        if new != old:
            atomic(ZCONFIG, new)
        service(ZAP, 'enable')
        service(ZAP, 'restart')

    def set_strategy(self, i):
        safe_live(self.c)
        old = read(ZCONFIG)
        ensure_exclusions()
        atomic(ZCONFIG, strategy_config(old, i))
        try:
            service(ZAP, 'restart')
        except Failure:
            atomic(ZCONFIG, old)
            try:
                service(ZAP, 'restart')
            except Failure:
                pass
            raise Failure('Конфигурация стратегии восстановлена; проверьте Zapret2.') from None

    def autotune(self, progress):
        original = read(ZCONFIG)
        strategy_config(original, 0)
        success = False
        entered = False
        report = []
        try:
            self.apply_mode('1')
            entered = True
            for i, (label, _) in enumerate(STRATEGIES):
                progress('Проверяю ' + label + '…')
                self.set_strategy(i)
                time.sleep(2)
                ok, detail = probe(self.c, 'www.youtube.com')
                report.append(label + ': ' + detail)
                if ok:
                    success = True
                    return True, '\n'.join(report)
            return False, '\n'.join(report)
        finally:
            if not success:
                if read(ZCONFIG) != original:
                    atomic(ZCONFIG, original)
                if entered:
                    service(ZAP, 'restart')

    def status(self):
        lines = ['📊 Статус: локальное состояние, без сетевых тестов.']
        try:
            u = UCI.load()
            mode = self.configured_mode(u)
            target = u.get(self.c['shunt'] + '.' + self.c['yt_rule'])
            lines += ['Настроенный режим: ' + MODES.get(mode, 'неизвестен/конфликт'),
                      'Passwall2 UCI enabled=' + u.get(self.c['global'] + '.enabled'),
                      'YouTube: ' + ('_direct' if target == '_direct' else 'VPS (' + self.c['vps'] + ')' if target == self.c['vps'] else 'неизвестно/конфликт')]
        except (Failure, OSError, ValueError):
            lines.append('UCI Passwall2/маршрут YouTube: не удалось прочитать.')
        snapshot = procd_snapshot()
        zap_instances = []
        for path, key, name in ((PW, 'passwall2', 'Passwall2'), (ZAP, 'zapret2', 'Zapret2')):
            boot = init_flag(path, 'enabled')
            runtime, instances = runtime_state(path, key, snapshot)
            lines.append(name + ': runtime: ' + runtime + '; автозапуск: ' + ('unknown' if boot is None else 'enabled' if boot else 'disabled'))
            if key == 'zapret2':
                zap_instances = instances
        try:
            text = read(ZCONFIG)
            index = strategy_index(text)
            enabled = re.findall(r'^NFQWS2_ENABLE=([^\n]*)', text, re.M)
            lines.append('Zapret2 NFQWS2_ENABLE=' + (enabled[0].strip() if len(enabled) == 1 else 'unknown'))
            lines.append('Стратегия в config: ' + (STRATEGIES[index][0] if index is not None else 'неизвестна/нестандартная'))
        except (OSError, ValueError):
            lines.append('Стратегия в config: файл недоступен.')
        lines += ['Активная стратегия: ' + active_strategy(zap_instances), overlay_status(),
                  'Состояние — на момент чтения; автозапуск и config не доказывают работу процесса. Curl — только по отдельной кнопке Direct.']
        return '\n'.join(lines)


OVERLAY = '/overlay'
PROC = '/proc'
SNAPSHOT = '/etc/zapret_bot/pre_install_snapshot'
SYSUPGRADE = '/etc/sysupgrade.conf'


def init_flag(path, action):
    try:
        p = run([path, action], timeout=8, check=False)
    except Failure:
        return None
    text = (p.stdout or '') + (p.stderr or '')
    if p.returncode not in (0, 1) or re.search(r'usage:|unknown (command|action)|not supported|not found', text, re.I):
        return None
    return p.returncode == 0


def procd_snapshot():
    # One local ubus read for both services, no probing of the WAN or VPS.
    try:
        p = run(['ubus', '-S', 'call', 'service', 'list', '{}'], timeout=8, check=False)
        result = json.loads(p.stdout) if p.returncode == 0 else None
        return result if isinstance(result, dict) else None
    except (Failure, TypeError, ValueError):
        return None


def runtime_state(path, name, snapshot):
    entry = (snapshot or {}).get(name, {})
    instances = entry.get('instances') if isinstance(entry, dict) else None
    if isinstance(instances, dict) and instances:
        values = list(instances.values())
        if all(isinstance(v, dict) and type(v.get('running')) is bool for v in values):
            running = [v for v in values if v['running']]
            if not running:
                return 'stopped (procd)', []
            for instance in running:
                pid = instance.get('pid')
                if type(pid) is int and pid > 0 and not os.path.isdir(PROC + '/' + str(pid)):
                    return 'unknown (procd running, PID не найден)', []
            return 'running (procd)', running
    try:
        script = read(path)
        supported = re.search(r'''^\s*(?:USE_PROCD\s*=\s*["']?1\b|running\s*\(\))''', script, re.M)
    except OSError:
        supported = False
    if not supported:
        return 'unknown (нет procd/подтверждённого running)', []
    flag = init_flag(path, 'running')
    return ('unknown (running недоступен)' if flag is None else
            'running (init running)' if flag else 'stopped (init running)'), []


def active_strategy(instances):
    strategies, unreadable = set(), False
    for instance in instances:
        pid = instance.get('pid')
        if type(pid) is not int or pid <= 0:
            unreadable = True
            continue
        try:
            with open(PROC + '/' + str(pid) + '/cmdline', 'rb') as source:
                data = source.read(65537)
            if len(data) > 65536:
                unreadable = True
                continue
            args = data.decode('utf-8').rstrip('\0').split('\0')
        except (OSError, UnicodeError):
            unreadable = True
            continue
        if not args or os.path.basename(args[0]) != 'nfqws2':
            continue
        values = [arg.partition('=')[2] for arg in args if arg.startswith('--lua-desync=')]
        index = next((i for i, (_, profile) in enumerate(STRATEGIES) if values == [profile]), None)
        if index is None:
            return 'неизвестна/нестандартные параметры nfqws2'
        strategies.add(index)
    if len(strategies) == 1:
        return STRATEGIES[next(iter(strategies))][0] + (' (часть PID недоступна)' if unreadable else ' (PID/cmdline)')
    return 'конфликт профилей процессов' if strategies else 'не подтверждена по PID/cmdline'


def overlay_status():
    try:
        stat = os.statvfs(OVERLAY)
        if stat.f_blocks <= 0:
            raise ValueError()
        unit = stat.f_frsize or stat.f_bsize
        free = stat.f_bavail * unit
        used = (stat.f_blocks - stat.f_bfree) * 100 / stat.f_blocks
        return ('⚠️ ' if used > 80 else '') + '/overlay: свободно %.1f МиБ; занято %.1f%%' % (free / 1048576, used) + (
            ' — выше 80%, освободите место до записи конфигов/обновления.' if used > 80 else '')
    except (OSError, ValueError):
        return '/overlay: свободное место неизвестно (раздел недоступен).'


def recovery_status():
    try:
        safe_parents(SNAPSHOT)
        snapshot_ok = (not os.path.islink(SNAPSHOT) and os.path.isdir(SNAPSHOT) and
                       not os.path.islink(SNAPSHOT + '/files') and os.path.isdir(SNAPSHOT + '/files') and
                       not os.path.islink(SNAPSHOT + '/complete') and os.path.isfile(SNAPSHOT + '/complete'))
    except (OSError, Failure):
        snapshot_ok = False
    present = os.path.lexists(SNAPSHOT)
    snapshot_line = 'Снимок до установки: ' + ('есть, complete найден' if snapshot_ok else
                                              'есть, но неполный/небезопасный' if present else 'ОТСУТСТВУЕТ')
    try:
        safe_parents(ROLLBACK)
        ready = (not os.path.islink(ROLLBACK) and os.path.isfile(ROLLBACK) and
                 os.stat(ROLLBACK).st_uid == 0 and os.stat(ROLLBACK).st_mode & 0o7777 == 0o700 and
                 os.access(ROLLBACK, os.X_OK))
    except (OSError, Failure):
        ready = False
    try:
        safe_parents(SYSUPGRADE)
        persisted = False
        if not os.path.islink(SYSUPGRADE) and os.path.isfile(SYSUPGRADE):
            with open(SYSUPGRADE) as source:
                persisted = any(line.rstrip('\r\n') == ROLLBACK for line in source)
    except (OSError, Failure):
        persisted = False
    script_line = 'rollback-pre-bot.sh: ' + ('готов (root:700)' if ready else 'НЕ ГОТОВ/отсутствует, ожидается root:700')
    script_line += '; sysupgrade: ' + ('сохранён' if persisted else 'нет записи')
    if not snapshot_ok:
        script_line += '; без полного снимка откат невозможен'
    return snapshot_line + '\n' + script_line + '\nПроверка файлов/маркера, не полная проверка содержимого снимка.'


class Telegram:
    def __init__(self, token):
        self.base = 'https://api.telegram.org/bot' + token + '/'
        self.file_base = 'https://api.telegram.org/file/bot' + token + '/'
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                                    urllib.request.HTTPSHandler())

    def request(self, request):
        try:
            return self.opener.open(request, timeout=40)
        except urllib.error.HTTPError as e:
            code = e.code
            e.close()
            raise Failure('Telegram HTTP %s' % code) from None
        except OSError:
            raise Failure('Telegram: ошибка сети.') from None

    def call(self, method, **data):
        req = urllib.request.Request(self.base + method, data=json.dumps(data).encode(), headers={'Content-Type': 'application/json'})
        try:
            with self.request(req) as r:
                result = json.load(r)
        except (OSError, ValueError):
            raise Failure('Telegram: неверный ответ.') from None
        if not result.get('ok'):
            raise Failure('Telegram отклонил запрос.')
        return result.get('result')

    def document(self, chat, filename):
        boundary = 'tgbo_' + os.urandom(12).hex()
        prefix = ('--' + boundary + '\r\nContent-Disposition: form-data; name="chat_id"\r\n\r\n' + str(chat) +
                  '\r\n--' + boundary + '\r\nContent-Disposition: form-data; name="document"; filename="openwrt-backup.tar.gz"\r\nContent-Type: application/gzip\r\n\r\n').encode()
        suffix = ('\r\n--' + boundary + '--\r\n').encode()
        size = os.path.getsize(filename)
        if size > LIMIT:
            raise Failure('Архив больше 2 МиБ.')
        def stream():
            yield prefix
            with open(filename, 'rb') as f:
                while True:
                    chunk = f.read(CHUNK)
                    if not chunk:
                        break
                    yield chunk
            yield suffix
        payload = stream()
        req = urllib.request.Request(self.base + 'sendDocument', data=payload, headers={
            'Content-Type': 'multipart/form-data; boundary=' + boundary,
            'Content-Length': str(len(prefix) + size + len(suffix))})
        try:
            with self.request(req) as r:
                result = json.load(r)
            if not result.get('ok'):
                raise Failure('Telegram отклонил бэкап.')
        except (OSError, ValueError):
            raise Failure('Не удалось отправить бэкап.') from None
        finally:
            payload.close()

    def download(self, file_id, target):
        result = self.call('getFile', file_id=file_id)
        path = result.get('file_path', '')
        if not re.fullmatch(r'[A-Za-z0-9_./-]+', path) or path.startswith('/') or '..' in path.split('/'):
            raise Failure('Неверный путь Telegram getFile.')
        if result.get('file_size', 0) > LIMIT:
            raise Failure('Архив больше 2 МиБ.')
        total = 0
        try:
            with self.request(urllib.request.Request(self.file_base + path)) as r, open(target, 'xb') as f:
                while True:
                    chunk = r.read(CHUNK)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > LIMIT:
                        raise Failure('Фактический размер превышает 2 МиБ.')
                    f.write(chunk)
        except OSError:
            raise Failure('Не удалось скачать архив.') from None


def safe_parents(path):
    parent = os.path.abspath(os.path.dirname(path))
    while True:
        if os.path.islink(parent) or not os.path.isdir(parent):
            raise Failure('Родительский каталог отсутствует или является ссылкой.')
        above = os.path.dirname(parent)
        if above == parent:
            break
        parent = above


def live(name):
    if name not in FILES:
        raise Failure('Путь не в белом списке.')
    path = os.path.join(ROOT, name)
    safe_parents(path)
    return path


def make_backup():
    private_dir(BACKUP)
    filename = BACKUP + '/openwrt-backup.tar.gz'
    total = 0
    selected = []
    for name in FILES:
        path = live(name)
        if not os.path.isfile(path) or os.path.islink(path) or os.path.getsize(path) > LIMIT:
            raise Failure('Нет обычного файла бэкапа или он больше 2 МиБ.')
        total += os.path.getsize(path)
        selected.append(name)
    if total + len(FILES) * 1024 + 10240 > EXPANDED_LIMIT:
        raise Failure('Конфигурации слишком велики.')
    run(['tar', '-czf', filename, '-C', ROOT, *selected])
    return filename


def unpack_checked(archive):
    # Bound decompression BEFORE tarfile sees metadata (including oversized PAX/longname headers).
    import tarfile
    if os.path.getsize(archive) > LIMIT:
        raise Failure('Архив больше 2 МиБ.')
    expanded = WORK + '/checked.tar'
    size = 0
    try:
        # BusyBox gzip; bound its pipe output before any tar parser sees metadata.
        # A malicious gzip cannot fill /tmp: kill it at the expanded byte limit.
        with subprocess.Popen(['gzip', '-dc', archive], stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as process:
            try:
                with open(expanded, 'xb') as out:
                    while True:
                        part = process.stdout.read(CHUNK)
                        if not part:
                            break
                        size += len(part)
                        if size > EXPANDED_LIMIT:
                            raise Failure('Распакованный архив больше 8 МиБ.')
                        out.write(part)
                if process.wait(timeout=5):
                    raise Failure('Повреждённый gzip.')
            finally:
                if process.poll() is None:
                    process.kill()
                process.wait()
        names = []
        # Reject extensions before TarFile.next() can allocate a PAX/longname payload.
        with open(expanded, 'rb') as raw:
            offset = 0
            header_count = 0
            while True:
                raw.seek(offset)
                header = raw.read(512)
                if len(header) != 512:
                    raise Failure('Обрезанный заголовок tar.')
                if not header.strip(b'\0'):
                    if size - offset < 1024:
                        raise Failure('Нет двух завершающих блоков tar.')
                    while True:
                        rest = raw.read(CHUNK)
                        if not rest:
                            break
                        if rest.strip(b'\0'):
                            raise Failure('Данные после конца tar запрещены.')
                    break
                header_count += 1
                if header_count > len(FILES):
                    raise Failure('Слишком много заголовков tar.')
                if header[156:157] not in (b'0', b'\0'):
                    raise Failure('Только обычные файлы: ссылки, каталоги, PAX, GNU longname и sparse запрещены.')
                encoded = header[124:136].strip(b'\0 ')
                if encoded and not re.fullmatch(b'[0-7]+', encoded):
                    raise Failure('Некорректный размер tar.')
                length = int(encoded or b'0', 8)
                if length > LIMIT:
                    raise Failure('Файл tar больше 2 МиБ.')
                offset += 512 + ((length + 511) // 512) * 512
                if offset > size:
                    raise Failure('Обрезанный tar.')
        with tarfile.open(expanded, mode='r:') as tar:
            for member in tar:
                name = member.name
                if (name not in FILES or name in names or not member.isfile() or member.sparse is not None
                        or member.size > LIMIT or member.linkname or member.pax_headers):
                    raise Failure('Запрещённый путь/тип, дубликат или размер файла в архиве.')
                if len(names) >= len(FILES):
                    raise Failure('Слишком много файлов.')
                target = WORK + '/data' + str(len(names))
                stream = tar.extractfile(member)
                with stream, open(target, 'xb') as dst:
                    remaining = member.size
                    while remaining:
                        chunk = stream.read(min(CHUNK, remaining))
                        if not chunk:
                            raise Failure('Обрезанный файл в tar.')
                        dst.write(chunk)
                        remaining -= len(chunk)
                names.append(name)
        if not names:
            raise Failure('Пустой архив.')
        os.unlink(archive)
        return names
    except (tarfile.TarError, subprocess.SubprocessError, EOFError, ValueError):
        raise Failure('Некорректный архив.') from None
    finally:
        if os.path.exists(expanded):
            os.unlink(expanded)


def validate_restore(c, names):
    staged = {name: WORK + '/data' + str(i) for i, name in enumerate(names)}
    candidate = c
    if 'etc/zapret_bot/config.json' in staged:
        candidate = json.loads(read(staged['etc/zapret_bot/config.json']))
        validate_settings(candidate)
        if candidate['token'] != c['token'] or candidate['admin'] != c['admin']:
            raise Failure('Восстановление не может менять Telegram-токен или ADMIN_ID.')
    if 'etc/config/passwall2' in staged:
        # UCI validates in a private config directory, not the live configuration.
        directory = WORK + '/uci'
        os.makedirs(directory, mode=0o700, exist_ok=True)
        atomic_copy(directory + '/passwall2', staged['etc/config/passwall2'])
        u = UCI.load(directory)
    else:
        u = UCI.load()
    for name in ('dhcp', 'firewall'):
        key = 'etc/config/' + name
        if key in staged:
            directory = WORK + '/uci'
            os.makedirs(directory, mode=0o700, exist_ok=True)
            atomic_copy(directory + '/' + name, staged[key])
            run(['uci', '-c', directory, '-q', 'show', name])
    policy(candidate, u)
    if Controller(candidate).configured_mode(u) not in MODES:
        raise Failure('Восстановление допускает только гибрид или резерв с default Direct.')
    if u.get(candidate['shunt'] + '.' + candidate['tg_rule']) != candidate['vps']:
        raise Failure('Восстановление должно сохранить Telegram через VPS.')
    if 'opt/zapret2/config' in staged:
        text = read(staged['opt/zapret2/config'])
        i = strategy_index(text)
        if i is None or strategy_config(text, i) != text:
            raise Failure('Можно восстановить только управляемый TLS-профиль Zapret2.')
        # Prevent arbitrary shell statements in the sourced zapret config.
        if strategy_config(text, 0) != strategy_config(read(ZCONFIG), 0):
            raise Failure('Изменения вне управляемой стратегии Zapret2 запрещены.')
    if 'opt/zapret2/ipset/zapret-hosts-user-exclude.txt' in staged:
        exclusions = set(read(staged['opt/zapret2/ipset/zapret-hosts-user-exclude.txt']).splitlines())
        if any(d not in exclusions for d in REQUIRED):
            raise Failure('В архиве отсутствуют обязательные исключения, включая telegram.org.')
    return candidate


def restore_files(control, names):
    if not names or len(names) != len(set(names)) or any(n not in FILES for n in names):
        raise Failure('Недопустимый список восстановления.')
    safe_live(control.c)
    no_pending_uci()
    for package in ('firewall', 'dhcp'):
        if 'etc/config/' + package in names:
            no_pending_uci(package)
    candidate = validate_restore(control.c, names)
    old_c = control.c
    written, attempted = [], []
    has_firewall = 'etc/config/firewall' in names
    fw4 = firewall_backend() if has_firewall else None
    firewall_attempted, check_failed = False, False
    restart = []
    if 'etc/config/dhcp' in names:
        restart.append('/etc/init.d/dnsmasq')
    if 'etc/config/passwall2' in names or candidate != old_c or has_firewall or 'etc/config/dhcp' in names:
        restart.append(PW)
    if any(n.startswith('opt/zapret2/') for n in names) or has_firewall:
        restart.append(ZAP)
    if sum(os.path.getsize(live(name)) for name in names) > EXPANDED_LIMIT:
        raise Failure('Исходные файлы больше лимита временного отката.')
    try:
        # Copy originals (including firewall) to private /tmp BEFORE replacing any file.
        for i, name in enumerate(names):
            path = live(name)
            if os.path.islink(path) or not os.path.isfile(path):
                raise Failure('Целевой файл отсутствует или является ссылкой.')
            if os.path.getsize(path) > LIMIT:
                raise Failure('Исходный файл слишком велик для безопасного восстановления.')
            atomic_copy(WORK + '/old' + str(i), path)
        for i, name in enumerate(names):
            atomic_copy(live(name), WORK + '/data' + str(i))
            written.append(i)
        if has_firewall:
            try:
                firewall_check(fw4)
            except Failure:
                check_failed = True
                raise
            firewall_attempted = True
            firewall_reload(fw4)
        control.c = candidate
        for path in restart:
            attempted.append(path)
            service(path, 'restart')
        warning = '\nfw4 недоступен: выполнен firewall reload без fw4 check.' if has_firewall and not fw4 else ''
        return 'Восстановлены файлы:\n' + '\n'.join('/' + n for n in names) + '\nКоманды применения выполнены. Проверьте диагностику.' + warning
    except Exception:
        control.c = old_c
        restored = True
        for i in reversed(written):
            try:
                atomic_copy(live(names[i]), WORK + '/old' + str(i))
            except (OSError, Failure):
                restored = False
        if restored:
            if firewall_attempted:
                try:
                    firewall_check(fw4)
                    firewall_reload(fw4)
                except Failure:
                    restored = False
            for path in attempted:
                try:
                    service(path, 'restart')
                except Failure:
                    restored = False
        if check_failed and restored:
            raise Failure('fw4 check отклонил архив. Исходные файлы возвращены; reload и перезапуски служб не выполнялись.') from None
        if not firewall_attempted and not attempted and restored:
            raise Failure('Ошибка восстановления; исходные файлы возвращены. Reload и перезапуски служб не выполнялись.') from None
        raise Failure('Ошибка восстановления; предпринят возврат файлов и затронутых служб. Проверьте SSH/LuCI: состояние сети не гарантируется.') from None


def atomic_copy(path, source):
    safe_parents(path)
    safe_parents(source)
    if os.path.islink(source) or not os.path.isfile(source):
        raise Failure('Небезопасный источник копирования.')
    tmp = path + '.bot-new'
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        mode = os.stat(path).st_mode & 0o777 if os.path.isfile(path) and not os.path.islink(path) else os.stat(source).st_mode & 0o777
        os.fchmod(fd, mode)
        with os.fdopen(fd, 'wb') as dst, open(source, 'rb') as src:
            while True:
                chunk = src.read(CHUNK)
                if not chunk:
                    break
                dst.write(chunk)
            dst.flush()
            os.fsync(dst.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.lexists(tmp):
            os.unlink(tmp)


def button(text, data):
    return {'text': text, 'callback_data': data}


LEASES = '/tmp/dhcp.leases'
ETHERS = '/etc/ethers'
FIREWALL = '/etc/config/firewall'
DEVICE_LIMIT = 256
PAGE_SIZE = 6


def device_mac(value):
    value = value.lower()
    if not re.fullmatch(r'[0-9a-f]{2}(?::[0-9a-f]{2}){5}', value):
        return None
    if int(value[:2], 16) & 1 or value == '00:00:00:00:00:00':
        return None
    return value


def device_ip(value):
    if len(value) > 45:
        return None
    if re.fullmatch(r'[0-9]+(?:\.[0-9]+){3}', value):
        parts = value.split('.')
        if any(int(p) > 255 or (len(p) > 1 and p[0] == '0') for p in parts):
            return None
        if int(parts[0]) in (0, 127) or int(parts[0]) >= 224:
            return None
        return value
    if not re.fullmatch(r'[0-9a-fA-F:]+', value) or value.count('::') > 1 or ':::' in value or (value.startswith(':') and not value.startswith('::')) or (value.endswith(':') and not value.endswith('::')):
        return None
    groups = [p for p in value.split(':') if p]
    if any(len(p) > 4 for p in groups) or not groups or value.lower().startswith('ff'):
        return None
    if ('::' in value and len(groups) < 8) or ('::' not in value and len(groups) == 8):
        return value.lower()
    return None


def device_name(value):
    # Hostnames are untrusted DHCP data. No control characters, bidi tricks or markup mode.
    return ''.join(c for c in value if c.isprintable()).strip()[:64]


def lease_records(lines):
    for line in lines:
        fields = line.split()
        if len(fields) < 3 or not re.fullmatch(r'[0-9]{1,12}', fields[0]):
            continue
        mac, ip = device_mac(fields[1]), device_ip(fields[2])
        if mac and ip and ':' not in ip:
            name = fields[3] if len(fields) > 3 else ''
            yield mac, ip, device_name(name) if name not in ('*', '""', "''") else '', int(fields[0])


def neighbor_records(lines):
    for line in lines:
        fields = line.split()
        if not fields or any(s in fields for s in ('FAILED', 'INCOMPLETE', 'NOARP')):
            continue
        try:
            ip = device_ip(fields[0])
            mac = device_mac(fields[fields.index('lladdr') + 1])
            iface = fields[fields.index('dev') + 1]
        except (ValueError, IndexError):
            continue
        if ip and mac and re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.:@-]{0,31}', iface):
            state = next((s for s in ('REACHABLE', 'DELAY', 'PROBE', 'STALE', 'PERMANENT') if s in fields), 'UNKNOWN')
            yield mac, ip, iface, state


def short_duration(seconds):
    minutes = max(0, int(seconds)) // 60
    if minutes < 1:
        return '<1м'
    days, minutes = divmod(minutes, 1440)
    hours, minutes = divmod(minutes, 60)
    return ((str(days) + 'д ' if days else '') + (str(hours) + 'ч ' if hours else '') + str(minutes) + 'м')


class Devices:
    """On-demand bounded inventory. No ping, polling timer, state file or OUI database."""
    def __init__(self):
        self.seen, self.rows, self.tools = {}, {}, None
        self.notices = []

    def optional(self, name, args):
        tool = self.tools.get(name)
        if not tool:
            return None
        try:
            result = run([tool] + args, timeout=5, check=False)
            return result.stdout if result.returncode == 0 else None
        except Failure:
            return None

    def rule_id(self, mac):
        return 'bot_block_' + mac.replace(':', '')

    def rule_specs(self, mac):
        common = dict(proto='all', src_mac=mac, target='REJECT', family='any', enabled='1', src='*')
        key = self.rule_id(mac)
        # INPUT companion closes the transparent-proxy bypass: TPROXY/REDIRECT uses INPUT,
        # not FORWARD. Neither rule matches the router's own locally generated OUTPUT.
        return {key: dict(common, name='zapret_bot block ' + mac, dest='*'),
                key + '_input': dict(common, name='zapret_bot local block ' + mac)}

    def owned_rule(self, u, mac):
        # Count options once per snapshot, not an O(clients × all UCI options) scan.
        if not hasattr(u, 'bot_counts'):
            u.bot_counts = {}
            for option in u.values:
                if option.startswith('bot_block_'):
                    section = option.partition('.')[0]
                    u.bot_counts[section] = u.bot_counts.get(section, 0) + 1
        for key, expected in self.rule_specs(mac).items():
            if u.types.get(key) != 'rule':
                return False
            if u.bot_counts.get(key) != len(expected) or any(u.get(key + '.' + option) != value for option, value in expected.items()):
                return False
        return True

    def firewall(self):
        return UCI(run(['uci', '-q', 'show', 'firewall']).stdout, 'firewall')

    def wifi(self):
        records = []
        listing = self.optional('ubus', ['-S', 'list', 'hostapd.*'])
        succeeded, failed = 0, False
        objects = [o for o in (listing or '').splitlines() if re.fullmatch(r'hostapd\.[A-Za-z0-9_][A-Za-z0-9_.:@-]{0,31}', o)]
        for obj in objects[:16]:
            output = self.optional('ubus', ['-S', 'call', obj, 'get_clients', '{}'])
            try:
                clients = json.loads(output)['clients']
                if not isinstance(clients, dict):
                    raise ValueError()
                succeeded += 1
                for mac, info in clients.items():
                    mac = device_mac(mac)
                    if mac and isinstance(info, dict) and info.get('assoc', True):
                        records.append((mac, obj[8:], obj))
                        if len(records) >= DEVICE_LIMIT:
                            return records
            except (ValueError, TypeError, KeyError):
                failed = True
        if succeeded and not failed:
            return records
        # Fallback only if hostapd ubus is unavailable/incomplete. Never scan nearby APs.
        listing = self.optional('iw', ['dev'])
        interfaces = re.findall(r'^\s*Interface ([A-Za-z0-9_][A-Za-z0-9_.:-]{0,31})\s*$', listing or '', re.M)
        for iface in interfaces[:16]:
            output = self.optional('iw', ['dev', iface, 'station', 'dump'])
            for value in re.findall(r'^Station ([0-9a-fA-F:]+)\s', output or '', re.M):
                mac = device_mac(value)
                if mac:
                    records.append((mac, iface, ''))
                    if len(records) >= DEVICE_LIMIT:
                        return records
        return records

    def lan_interfaces(self):
        local, wan = {'br-lan'}, set()
        output = self.optional('ubus', ['-S', 'call', 'network.interface', 'dump', '{}'])
        try:
            interfaces = json.loads(output)['interface']
            for interface in interfaces:
                name, dev = interface.get('interface', ''), interface.get('l3_device', '')
                if not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.:@-]{0,31}', dev) or name == 'loopback':
                    continue
                default = any(route.get('target') in ('0.0.0.0', '::') and route.get('mask') in (0, '0') for route in interface.get('route', []))
                if name.startswith('wan') or default or interface.get('proto') in ('pppoe', 'ppp', 'pptp', 'l2tp'):
                    wan.add(dev)
                else:
                    local.add(dev)
        except (ValueError, TypeError, KeyError, AttributeError):
            self.notices.append('LAN-интерфейсы: fallback br-lan + известные DHCP/Wi-Fi MAC; WAN не сканируется.')
        return local - wan, wan

    def scan(self):
        if self.tools is None:
            import shutil
            self.tools = {name: shutil.which(name) for name in ('ip', 'ubus', 'iw', 'fw4', 'conntrack')}
        rows, ethers = {}, {}
        self.notices = []
        now, tick = time.time(), time.monotonic()
        def entry(mac):
            if mac not in rows and len(rows) < DEVICE_LIMIT:
                rows[mac] = dict(mac=mac, name='', ips=set(), ifaces=set(), wifi=set(),
                                 states=set(), neighbor_ips=set(), expiry=None, lease_ip=None,
                                 blocked=False, conflict=False)
            return rows.get(mac)
        u = self.firewall()
        # Include blocked/offline clients so their rules can always be removed after restart.
        for key in u.types:
            match = re.fullmatch(r'bot_block_([0-9a-f]{12})(?:_input)?', key)
            if match:
                mac = device_mac(':'.join(match[1][i:i + 2] for i in range(0, 12, 2)))
                if mac:
                    row = entry(mac)
                    if row is not None:
                        row['blocked'] = self.owned_rule(u, mac)
                        row['conflict'] = not row['blocked']
        try:
            with open(ETHERS) as source:
                for i, line in enumerate(source):
                    if i >= DEVICE_LIMIT * 4:
                        break
                    fields = line.split('#', 1)[0].split()
                    if len(fields) >= 2:
                        mac = device_mac(fields[0])
                        if mac and not device_ip(fields[1]):
                            ethers[mac] = device_name(fields[1])
        except FileNotFoundError:
            pass
        try:
            with open(LEASES) as source:
                for i, (mac, ip, name, expiry) in enumerate(lease_records(source)):
                    if i >= DEVICE_LIMIT * 4:
                        break
                    row = entry(mac)
                    if row is not None:
                        row.update(name=name, expiry=expiry, lease_ip=ip)
                        if len(row['ips']) < 8:
                            row['ips'].add(ip)
        except FileNotFoundError:
            pass
        local, wan = self.lan_interfaces()
        wireless = self.wifi()
        known = set(rows) | {item[0] for item in wireless}
        output = self.optional('ip', ['neigh', 'show'])
        if output is None:
            self.notices.append('ARP/ND недоступен; список DHCP не доказывает подключение.')
        for mac, ip, iface, state in neighbor_records((output or '').splitlines()):
            if iface in wan or (iface not in local and mac not in known):
                continue
            row = entry(mac)
            if row is not None:
                if len(row['ips']) < 8:
                    row['ips'].add(ip)
                if len(row['ifaces']) < 16:
                    row['ifaces'].add(iface)
                if len(row['neighbor_ips']) < 8:
                    row['neighbor_ips'].add(ip)
                row['states'].add(state)
        for mac, iface, obj in wireless:
            row = entry(mac)
            if row is not None:
                row['ifaces'].add(iface)
                if obj or not any(link[0] == iface for link in row['wifi']):
                    row['wifi'].add((iface, obj))
        self.seen = {mac: pair for mac, pair in self.seen.items() if tick - pair[1] < 86400}
        for mac, row in rows.items():
            key = self.rule_id(mac)
            row['conflict'] = row['conflict'] or (any(k in u.types for k in (key, key + '_input')) and not self.owned_rule(u, mac))
            row['name'] = row['name'] or ethers.get(mac) or 'Неизвестное устройство'
            # Expired DHCP alone is not activity. Uptime is never inferred from lease expiry.
            observed = row['wifi'] or row['states'] or (row['expiry'] is not None and (row['expiry'] == 0 or row['expiry'] > now))
            if observed:
                first, last = self.seen.get(mac, (tick, tick))
                self.seen[mac] = (first if tick - last < 86400 else tick, tick)
            row['first'] = self.seen.get(mac, (None, 0))[0]
        # Fixed-size, pruned only on manual refresh; no growing device history or timers.
        if len(self.seen) > DEVICE_LIMIT * 2:
            self.seen = dict(sorted(self.seen.items(), key=lambda item: item[1][1], reverse=True)[:DEVICE_LIMIT * 2])
        self.rows = rows
        if len(rows) >= DEVICE_LIMIT:
            self.notices.append('Показаны не более 256 MAC; список ограничен.')
        return rows

    def describe(self, row, compact=False):
        def limited(values, count):
            values = sorted(values)
            return ', '.join(values[:count]) + (' … (+%s)' % (len(values) - count) if len(values) > count else '')
        if row['wifi']:
            link = 'Wi-Fi: ' + limited({item[0] for item in row['wifi']}, 2 if compact else 16)
        elif row['ifaces']:
            link = 'LAN/ARP/ND: ' + limited(row['ifaces'], 2 if compact else 16) + ' (Wi-Fi не подтверждён)'
        else:
            link = 'Тип подключения неизвестен'
        states = ', '.join(sorted(row['states'])) or 'нет ARP/ND'
        observed = ('с первой фиксации ботом ~' + short_duration(time.monotonic() - row['first'])
                    if row['first'] is not None else 'время активности неизвестно')
        expiry = row['expiry']
        lease = ('аренда: ещё ' + short_duration(expiry - time.time()) if expiry and expiry > time.time() else
                 'аренда истекла' if expiry else 'срок аренды недоступен')
        status = '⛔ Заблокирован (UCI)' if row['blocked'] else '⚠️ Конфликт UCI-правила' if row['conflict'] else 'Не заблокирован ботом'
        return (row['name'] + '\nIP: ' + (limited(row['ips'], 2 if compact else 8) or 'неизвестен') + '\nMAC: ' + row['mac'] +
                '\n' + link + '; ' + states + '\n' + observed + '; ' + lease + '\n' + status)

    def identity(self, row):
        return row['mac'], row['name'], tuple(sorted(row['ips'])), row['blocked'], row['conflict']

    def change(self, c, mac, block, expected):
        mac = device_mac(mac)
        if not mac or not self.tools or not self.tools.get('fw4'):
            raise Failure('Для блокировки/разблокировки необходим fw4; изменений нет.')
        safe_live(c)
        if run([PW, 'running'], check=False).returncode:
            raise Failure('Passwall2 не подтверждает работу; изменений нет. Проверьте SSH/LuCI.')
        rows = self.scan()
        row = rows.get(mac)
        if row is None or self.identity(row) != expected or row['conflict'] or row['blocked'] == block:
            raise Failure('Имя/IP/состояние устройства изменились. Обновите список и подтвердите заново.')
        if run(['uci', 'changes', 'firewall']).stdout.strip():
            raise Failure('Сначала сохраните или отмените изменения firewall в LuCI.')
        safe_parents(FIREWALL)
        if os.path.islink(FIREWALL) or not os.path.isfile(FIREWALL) or os.path.getsize(FIREWALL) > LIMIT:
            raise Failure('Небезопасный или слишком большой конфиг firewall.')
        with open(FIREWALL, 'rb') as source:
            original = source.read(LIMIT + 1)
        if len(original) > LIMIT:
            raise Failure('Конфиг firewall вырос: повторите после локальной проверки.')
        mode = os.stat(FIREWALL).st_mode & 0o777
        commands = []
        for key, options in self.rule_specs(mac).items():
            if block:
                commands.append('set firewall.' + key + '=rule')
                for name, value in options.items():
                    commands.append("set firewall." + key + '.' + name + "='" + value + "'")
                commands.append('reorder firewall.' + key + '=0')  # Before broad ACCEPTs.
            else:
                commands.append('delete firewall.' + key)
        commands.append('commit firewall')
        phase = 'UCI'
        fw4 = self.tools['fw4']
        try:
            run(['uci', 'batch'], data='\n'.join(commands) + '\n')
            phase = 'fw4 check'
            firewall_check(fw4)
            phase = 'reload'
            firewall_reload(fw4)
        except Exception:
            try:
                run(['uci', 'revert', 'firewall'], check=False)
            except Failure:
                pass
            try:
                atomic_bytes(FIREWALL, original)
                os.chmod(FIREWALL, mode)
            except (OSError, Failure):
                raise Failure('Ошибка firewall; не удалось вернуть исходный файл. Нужна проверка SSH/LuCI.') from None
            if phase != 'reload':
                raise Failure(phase + ' отклонил изменения firewall. Исходный файл возвращён; reload не выполнялся, действующие правила бот не менял.') from None
            try:
                firewall_check(fw4)
                firewall_reload(fw4)
            except Failure:
                raise Failure('Ошибка reload; исходный файл возвращён, но применение возврата не подтверждено. Проверьте SSH/LuCI.') from None
            raise Failure('Ошибка reload firewall; исходный файл возвращён и применён. Проверьте SSH/LuCI.') from None
        if not block:
            return '✅ MAC разблокирован. Оба правила бота удалены; чужие правила не изменены.'
        notes = []
        conntrack = self.tools.get('conntrack')
        if len(rows) >= DEVICE_LIMIT:
            conntrack = None
            notes.append('Лимит списка: сброс conntrack пропущен, полнота IP→MAC не подтверждена.')
        if conntrack:
            # Avoid flushing another client's sessions when DHCP/ARP ownership is ambiguous.
            for ip in sorted(row['ips']):
                owners = [r['mac'] for r in rows.values() if ip in r['ips']]
                if len(owners) != 1 or (ip == row['lease_ip'] and row['expiry'] and row['expiry'] <= time.time() and ip not in row['neighbor_ips']):
                    notes.append('Не сброшены соединения IP ' + ip + ': неоднозначная/истёкшая привязка.')
                    continue
                for direction in ('-s', '-d'):
                    try:
                        result = run([conntrack, '-D', '-f', 'ipv6' if ':' in ip else 'ipv4', direction, ip], timeout=5, check=False, quiet=True)
                        if result.returncode not in (0, 1):
                            notes.append('Сброс conntrack завершился ошибкой.')
                    except Failure:
                        notes.append('Сброс conntrack недоступен.')
        else:
            notes.append('Нет conntrack: старые/offload-соединения могут жить до истечения.')
        for iface, obj in sorted(row['wifi']):
            kicked = False
            if obj:
                result = self.optional('ubus', ['-S', 'call', obj, 'del_client', json.dumps(dict(addr=mac, reason=5, deauth=True, ban_time=0))])
                kicked = result is not None
            if not kicked:
                kicked = self.optional('iw', ['dev', iface, 'station', 'del', mac]) is not None
            if not kicked:
                notes.append('Не удалось отключить Wi-Fi на ' + iface + '.')
        return ('⛔ MAC заблокирован: форвардинг WAN/LAN и доступ к самому роутеру, IPv4/IPv6.\n'
                'Проводной порт не выключается; L2-обмен внутри моста этим правилом не блокируется.\n' + '\n'.join(dict.fromkeys(notes)))


class Bot:
    def __init__(self, c, api, control):
        self.c, self.api, self.control = c, api, control
        self.pending = None
        self.restore_names = None
        self.devices = Devices()
        self.device_confirm = None
        self.device_page = 0

    def discard_restore(self):
        # Never recursively remove somebody else\'s /tmp directory.
        if self.restore_names is not None:
            clean(WORK)
        self.restore_names = None

    def expire(self):
        if self.pending and self.pending[2] < time.monotonic():
            self.pending = None
            self.device_confirm = None
            self.discard_restore()

    def menu(self, page):
        if page == 'devices':
            return self.device_menu(0, refresh=True)
        if page == 'routes':
            current = self.control.configured_mode()
            return '🌍 Маршрутизация (Passwall2 всегда включён)', [
                [button(('✅ ' if current == k else '') + v, 'mode:' + k)] for k, v in MODES.items()] + [
                [button('🔄 Перезагрузить Passwall 2', 'pw:restart')], [button('← Главное меню', 'home')]]
        if page == 'strategies':
            i = strategy_index(read(ZCONFIG))
            return '🛡️ Стратегии Zapret2 (галочка — конфигурация)', [
                [button(('✅ ' if i == j else '') + label, 'strategy:' + str(j))] for j, (label, _) in enumerate(STRATEGIES)] + [
                [button('Вкл', 'zap:start'), button('Выкл', 'zap:stop'), button('Перезапуск', 'zap:restart')],
                [button('← Главное меню', 'home')]]
        if page == 'backups':
            return ('💾 Бэкап и восстановление\nАрхив содержит токен и настройки VPS. '
                    'Загрузите .tar.gz/.tgz до 2 МиБ для проверки. Только доверенные архивы.\n\n' + recovery_status(), [
                        [button('Скачать бэкап в Telegram', 'backup')],
                        [button('⏪ Откат до установки', 'rollback')], [button('← Главное меню', 'home')]])
        return 'Управление OpenWrt', [[button('🌍 Маршрутизация', 'routes')],
            [button('🛡️ Стратегии Zapret2', 'strategies')], [button('🔍 Автоподбор', 'auto')],
            [button('📊 Статус и диагностика', 'status')], [button('📱 Устройства', 'devices')],
            [button('💾 Бэкап и восстановление', 'backups')]]

    def device_menu(self, page=0, refresh=False):
        if refresh:
            self.devices.scan()
        rows = sorted(self.devices.rows.values(), key=lambda r: (not r['blocked'], r['name'].casefold(), r['mac']))
        pages = max(1, (len(rows) + PAGE_SIZE - 1) // PAGE_SIZE)
        page = min(max(0, page), pages - 1)
        self.device_page = page
        lines = ['📱 Устройства — %s; страница %s/%s' % (len(rows), page + 1, pages),
                 'Первая фиксация ботом ≠ время подключения. DHCP/STALE не доказывают присутствие.']
        buttons = []
        for row in rows[page * PAGE_SIZE:(page + 1) * PAGE_SIZE]:
            lines.append(self.devices.describe(row, compact=True))
            mac = row['mac'].replace(':', '')
            buttons.append([button(row['name'][:28], 'dev:show:' + mac)] + ([] if row['conflict'] else [
                button('✅ Разблокировать' if row['blocked'] else '⛔ Блокировать', 'dev:' + ('unblock:' if row['blocked'] else 'block:') + mac)]))
        if not rows:
            lines.append('Клиенты не найдены. Это не активное сканирование сети.')
        lines.extend(self.devices.notices[:3])
        nav = []
        if page:
            nav.append(button('←', 'dev:page:' + str(page - 1)))
        if page + 1 < pages:
            nav.append(button('→', 'dev:page:' + str(page + 1)))
        if nav:
            buttons.append(nav)
        buttons += [[button('🔄 Обновить', 'devices')], [button('← Главное меню', 'home')]]
        return '\n\n'.join(lines), buttons

    def device_callback(self, data, chat, mid):
        page = re.fullmatch(r'dev:page:([0-9]{1,3})', data)
        if page:
            self.display(chat, mid, *self.device_menu(int(page[1])))
            return
        match = re.fullmatch(r'dev:(show|block|unblock):([0-9a-f]{12})', data)
        if not match:
            raise Failure('Недопустимое действие устройства.')
        action, compact = match.groups()
        mac = ':'.join(compact[i:i + 2] for i in range(0, 12, 2))
        row = self.devices.rows.get(mac)
        if row is None:
            raise Failure('Откройте и обновите список устройств.')
        if action == 'show':
            rows = [] if row['conflict'] else [[button('✅ Разблокировать' if row['blocked'] else '⛔ Блокировать',
                    'dev:' + ('unblock:' if row['blocked'] else 'block:') + compact)]]
            self.display(chat, mid, self.devices.describe(row), rows + [[button('← Устройства', 'dev:page:' + str(self.device_page))]])
            return
        # Refresh before showing the precise target, then compare it again after confirmation.
        row = self.devices.scan().get(mac)
        block = action == 'block'
        if row is None or row['conflict'] or row['blocked'] == block:
            raise Failure('Состояние устройства изменилось или есть конфликт UCI. Обновите список.')
        description = ('⚠️ ВНИМАНИЕ: можно заблокировать собственное устройство!\n' if block else 'Снять правило бота для устройства?\n')
        description += self.devices.describe(row)
        description += ('\nБудут закрыты форвардинг WAN/LAN и доступ к роутеру (LuCI/SSH/DNS/локальный прокси). Для разблокировки может потребоваться мобильный интернет! Текущие соединения сбрасываются, Wi-Fi отключается при наличии инструментов. L2 внутри моста не блокируется.'
                        if block else '\nЧужие правила firewall не изменяются.')
        self.confirm(chat, mid, data, description)
        self.device_confirm = (data, mac, block, self.devices.identity(row))

    def display(self, chat, mid, text, rows):
        params = dict(chat_id=chat, text=text[:3900], reply_markup={'inline_keyboard': rows})
        if mid:
            self.api.call('editMessageText', message_id=mid, **params)
            return mid
        result = self.api.call('sendMessage', **params)
        return result['message_id']

    def confirm(self, chat, mid, action, description):
        nonce = os.urandom(12).hex()
        mid = self.display(chat, mid, description + '\nПодтверждение: 60 секунд. Перезапуск может временно прервать Telegram; нужен SSH/VPN.',
                           [[button('Подтвердить', 'confirm:' + nonce)], [button('Отмена', 'home')]])
        self.pending = (nonce, action, time.monotonic() + 60, mid)

    def receive_restore(self, chat, document):
        self.discard_restore()
        self.pending = None
        self.device_confirm = None
        if document.get('file_size', LIMIT + 1) > LIMIT or not document.get('file_name', '').endswith(('.tar.gz', '.tgz')):
            raise Failure('Нужен .tar.gz/.tgz до 2 МиБ.')
        safe_live(self.c)
        private_dir(WORK)
        # Only now do we own the directory and may clean it on failures.
        self.restore_names = []
        try:
            self.api.download(document['file_id'], WORK + '/upload.tar.gz')
            self.restore_names = unpack_checked(WORK + '/upload.tar.gz')
            validate_restore(self.c, self.restore_names)
            self.confirm(chat, None, 'restore', 'Восстановить (включая возможный перезапуск firewall)?\n' + '\n'.join('/' + n for n in self.restore_names))
        except Exception:
            self.discard_restore()
            raise

    def handle(self, update):
        self.expire()
        q = update.get('callback_query')
        m = q.get('message', {}) if q else update.get('message', {})
        user, chat = (q or m).get('from', {}), m.get('chat', {})
        uid = self.c['admin']
        if type(user.get('id')) is not int or user['id'] != uid or user.get('is_bot') or chat.get('id') != uid or chat.get('type') != 'private':
            return
        mid = m.get('message_id') if q else None
        home = [[button('Главное меню', 'home')]]
        try:
            if not q:
                if abs(time.time() - m.get('date', 0)) > 120 or 'forward_origin' in m or 'forward_date' in m:
                    return
                if 'document' in m:
                    self.receive_restore(uid, m['document'])
                elif m.get('text', '').split('@')[0] in ('/start', '/help', '/menu'):
                    self.pending = None
                    self.device_confirm = None
                    self.discard_restore()
                    self.display(uid, None, *self.menu('home'))
                return
            self.api.call('answerCallbackQuery', callback_query_id=q['id'])
            data = q.get('data', '')
            if data.startswith('confirm:'):
                pending, self.pending = self.pending, None
                if not pending or pending[0] != data[8:] or pending[2] < time.monotonic() or pending[3] != mid:
                    self.discard_restore()
                    self.device_confirm = None
                    self.display(uid, mid, 'Подтверждение недействительно.', home)
                    return
                try:
                    self.display(uid, mid, 'Выполняю…', [])
                    text, rows = self.execute(pending[1], uid, mid)
                    self.display(uid, mid, text, rows)
                finally:
                    self.device_confirm = None
                    if pending[1] == 'restore':
                        self.discard_restore()
                return
            self.pending = None
            self.device_confirm = None
            self.discard_restore()
            if data.startswith('dev:'):
                self.device_callback(data, uid, mid)
            elif data in ('home', 'routes', 'strategies', 'backups', 'devices'):
                self.display(uid, mid, *self.menu(data))
            elif data == 'status':
                self.display(uid, mid, self.control.status(), [[button('Проверить Direct (включить гибрид)', 'diagnose')], *home])
            elif data in ('auto', 'diagnose', 'backup', 'rollback', 'pw:restart', 'zap:start', 'zap:stop', 'zap:restart') or data in ['mode:' + k for k in MODES] or data in ['strategy:' + str(i) for i in range(len(STRATEGIES))]:
                description = 'Подтвердить ' + data + '?'
                if data == 'rollback':
                    description += ' Вернуть исходные файлы и службы, удалить текущего бота. Связь может пропасть; нужен SSH. Пакеты остаются.'
                if data in ('auto', 'diagnose') or data == 'mode:1':
                    description += ' YouTube → Direct, Passwall2 остаётся включён. Zapret2 NFQWS2_OPT заменяется TLS-профилем. После теста остаётся гибрид.'
                self.confirm(uid, mid, data, description)
        except Failure as error:
            self.display(uid, mid, str(error), home)
        except (OSError, ValueError):
            self.display(uid, mid, 'Ошибка или небезопасная конфигурация. Проверьте LuCI/локальный журнал; повторять команду вслепую нельзя.', home)

    def execute(self, action, chat, mid):
        home = [[button('Статус', 'status'), button('Главное меню', 'home')]]
        if action.startswith('dev:'):
            context, self.device_confirm = self.device_confirm, None
            if not context or context[0] != action:
                raise Failure('Подтверждение устройства недействительно.')
            text = self.devices.change(self.c, context[1], context[2], context[3])
            self.devices.rows = {}
            return text, [[button('📱 Устройства', 'devices')], *home]
        if action.startswith('mode:'):
            self.control.apply_mode(action[5:])
            return 'Применён режим: ' + MODES[action[5:]], home
        if action == 'pw:restart':
            safe_live(self.c)
            service(PW, 'restart')
            return 'Команда перезапуска Passwall2 выполнена.', home
        if action.startswith('zap:'):
            if action not in ('zap:start', 'zap:stop', 'zap:restart'):
                raise Failure('Недопустимое действие Zapret2.')
            safe_live(self.c)
            if action == 'zap:start':
                self.control.start_zapret()
            else:
                ensure_exclusions()
                service(ZAP, action[4:])
            return 'Команда Zapret2 выполнена.', home
        if action.startswith('strategy:'):
            self.control.set_strategy(int(action[9:]))
            return 'Стратегия установлена.', home
        if action == 'backup':
            safe_live(self.c)
            private_dir(BACKUP)
            try:
                path = make_backup()
                self.api.document(chat, path)
            finally:
                # make_backup only owns BACKUP after private_dir succeeds.
                if os.path.isdir(BACKUP) and not os.path.islink(BACKUP) and os.stat(BACKUP).st_uid == os.geteuid():
                    clean(BACKUP)
            return 'Бэкап отправлен. Не публикуйте архив: внутри секреты.', home
        if action == 'rollback':
            safe_parents(ROLLBACK)
            if os.path.islink(ROLLBACK) or not os.path.isfile(ROLLBACK) or os.stat(ROLLBACK).st_uid != 0 or os.stat(ROLLBACK).st_mode & 0o7777 != 0o700 or not os.access(ROLLBACK, os.X_OK):
                raise Failure('Небезопасный или отсутствующий скрипт отката; используйте SSH.')
            # Notification must succeed before detaching: procd will stop this bot.
            self.display(chat, mid, '⏪ Запускаю откат до установки. Бот остановится; результат: /tmp/zapret_bot_rollback.log. При потере связи используйте SSH.', [])
            fd = os.open('/tmp/zapret_bot_rollback.log', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as log:
                subprocess.Popen(['/bin/sh', ROLLBACK, '--from-bot'], stdin=subprocess.DEVNULL,
                                 stdout=log, stderr=subprocess.STDOUT, start_new_session=True, close_fds=True)
            return 'Откат запущен. Не отправляйте новые команды. Проверяйте через SSH.', []
        if action == 'restore':
            text = restore_files(self.control, self.restore_names)
            self.c = self.control.c
            return text, home
        if action == 'diagnose':
            self.control.apply_mode('1')
            lines = []
            for host in ('ya.ru', 'www.youtube.com'):
                ok, detail = probe(self.c, host)
                lines.append(('✅ ' if ok else '❌ ') + host + ': ' + detail)
            return '\n'.join(lines) + '\nПроверка HTTPS-страниц, не видеопотока. Остался гибридный режим.', home
        if action == 'auto':
            def progress(text):
                try:
                    self.display(chat, mid, text, [])
                except Failure:
                    pass
            ok, report = self.control.autotune(progress)
            return ('Первая отвечающая стратегия:\n' if ok else 'Нет успеха; исходный config Zapret2 восстановлен.\n') + report, (home if ok else [[button('YouTube → VPS', 'mode:2')], *home])
        raise Failure('Недопустимое действие.')


def run_main():
    os.umask(0o077)
    try:
        c = json.loads(read(CONFIG))
        control = Controller(c)
        api = Telegram(c['token'])
        bot = Bot(c, api, control)
        # Clean leftovers only in root-private application directories.
        for path in (WORK, BACKUP):
            if os.path.isdir(path) and not os.path.islink(path) and os.stat(path).st_uid == os.geteuid() and not os.stat(path).st_mode & 0o077:
                clean(path)
    except Exception:
        print('zapret_bot: проверьте конфигурацию', flush=True)
        return
    offset, ready, delay = None, False, 1
    while True:
        try:
            bot.expire()  # housekeeping during existing polls, no worker/timer/process
            if not ready:
                api.call('deleteWebhook', drop_pending_updates=True)
                ready = True
            for update in api.call('getUpdates', offset=offset, timeout=30, limit=10, allowed_updates=['message', 'callback_query']):
                offset = update['update_id'] + 1
                try:
                    bot.handle(update)
                except Exception as e:
                    print('zapret_bot: update failed (' + type(e).__name__ + ')', flush=True)
            delay = 1
        except Exception as e:
            print('zapret_bot: retry (' + type(e).__name__ + ')', flush=True)
            time.sleep(delay)
            delay = min(delay * 2, 60)


def main():
    os.umask(0o077)
    try:
        fd = os.open(LOCK, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as lock:
            try:
                os.lockf(lock.fileno(), os.F_TLOCK, 0)
            except OSError:
                print('zapret_bot: другая копия уже запущена', flush=True)
                return
            run_main()
    except OSError:
        print('zapret_bot: ошибка блокировки процесса', flush=True)


if __name__ == '__main__':
    main()
PYTHON_BOT
BOT_INSTALL_UPDATE="$EXISTING_CONFIG" python3 - <<'PREFLIGHT'
import json
import os
scope = {"__name__": "preflight"}
try:
    exec(compile(open('/root/zapret_bot.py.new').read(), '/root/zapret_bot.py.new', 'exec'), scope)
    update = os.environ['BOT_INSTALL_UPDATE'] == '1'
    config_path = '/etc/zapret_bot/config.json' if update else '/etc/zapret_bot/config.new'
    with open(config_path) as source:
        config = json.load(source)
    scope['validate_settings'](config)
    scope['safe_live'](config)
    if scope['run']([scope['PW'], 'enabled'], check=False).returncode:
        raise scope['Failure']('Включите автозапуск Passwall2 перед установкой.')
    scope['strategy_config'](scope['read']('/opt/zapret2/config'), 0)
    if not update:
        scope['ensure_exclusions']()
    else:
        exclusions = set(scope['read'](scope['EXCLUDE']).splitlines())
        if any(d not in exclusions for d in scope['REQUIRED']):
            raise scope['Failure']('Проверьте обязательные исключения Zapret2 локально. Обновление не меняет сетевые конфиги.')
except Exception as error:
    if isinstance(error, scope.get('Failure', ())):
        print('Preflight: ' + str(error))
    else:
        print('Preflight failed: verify parameters and Python modules (no changes applied).')
    raise SystemExit(1)
print('Passwall2 section types/order and zapret2 config syntax validated.')
PREFLIGHT

# Stop the previous version from this project to avoid two pollers using one token.
if [ -x /etc/init.d/tgbo ]; then
    /etc/init.d/tgbo stop
    /etc/init.d/tgbo disable
fi
if [ -x /etc/init.d/zapret_bot ]; then
    /etc/init.d/zapret_bot stop
fi
if [ "$EXISTING_CONFIG" -eq 0 ]; then
    # Refuse to overwrite a file created concurrently after the initial check.
    [ ! -e /etc/zapret_bot/config.json ] && [ ! -L /etc/zapret_bot/config.json ] || exit 1
    mv -f /etc/zapret_bot/config.new /etc/zapret_bot/config.json
fi
mv -f /root/zapret_bot.py.new /root/zapret_bot.py
chmod 600 /etc/zapret_bot/config.json
chmod 700 /root/zapret_bot.py
cat > /etc/init.d/zapret_bot <<'INIT_SCRIPT'
#!/bin/sh /etc/rc.common
START=99
STOP=10
USE_PROCD=1
start_service() {
    procd_open_instance
    procd_set_param command /usr/bin/python3 -u /root/zapret_bot.py
    procd_set_param respawn 3600 5 5
    procd_set_param file /etc/zapret_bot/config.json
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}
INIT_SCRIPT
chmod 755 /etc/init.d/zapret_bot
[ ! -L /etc/sysupgrade.conf ] || { echo 'Unexpected sysupgrade.conf symlink.' >&2; exit 1; }
touch /etc/sysupgrade.conf
for path in /root/zapret_bot.py /root/rollback-pre-bot.sh /etc/zapret_bot/ /etc/init.d/zapret_bot \
    /etc/rc.d/S99zapret_bot /etc/rc.d/K10zapret_bot /etc/config/passwall2 \
    /opt/zapret2/config /opt/zapret2/ipset/zapret-hosts-user-exclude.txt; do
    grep -qxF "$path" /etc/sysupgrade.conf || printf '%s\n' "$path" >> /etc/sysupgrade.conf
done
/etc/init.d/zapret_bot enable
/etc/init.d/zapret_bot start
echo 'Installed. Open your bot and send /start. Logs: logread -e zapret_bot'
echo 'Recovery snapshots: /etc/zapret_bot/pre_install_snapshot (contains sensitive Passwall2 settings).'
echo 'Passwall2 remains enabled. No route has been switched yet. Test near the router with independent SSH/VPN access.'
echo 'Sysupgrade preserves files, not packages/binaries. Reinstall dependencies after firmware upgrades.'
