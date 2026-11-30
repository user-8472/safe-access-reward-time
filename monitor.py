#!/usr/bin/env python
# Health monitor, run every minute as the app user (root's crontab starts it
# through the root-owned monitor_launcher.sh, which drops to the app user -
# nothing here needs root, only files the root daemons make world-readable).
#
# Raises one alert when a check starts failing and one when it recovers,
# rather than repeating every minute, and also reports one-off events (a
# forced DDNS update, a matching line in a watched log, an action in the app's
# activity log that failed). It also sends the weekly usage summary (Sundays
# from WEEKLY_HOUR) to admin links that opted in. Alerts are always
# written to monitor.log and, when email is configured (see send_email), to
# every admin link with an email that ticked "Alert emails". Alerts that couldn't be emailed
# stay queued and are retried on the next run. The current set of problems
# is kept in monitor.state, which the app reads to show a warning banner.
#
# Built-in checks: the web app answering, apply_daemon's heartbeat, and
# cert-sync.sh's last result. More can be added in config.json:
#   "monitor": {
#     "heartbeats": {"name": "/path/to/heartbeat"},
#     "status_files": {"name": {"path": "/path/to/status", "max_age": 300}},
#     "log_watches": {"name": {"path": "/path/to/log", "pattern": "regex"}}
#   }
import json
import logging
import logging.handlers
import os
import re
import smtplib
import socket
import sqlite3
import ssl
import subprocess
import sys
import time
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
try:
    from html import escape as html_escape
except ImportError:  # Python 2
    from cgi import escape as html_escape

APP_DIR = os.path.dirname(os.path.abspath(__file__))
STATE_PATH = os.path.join(APP_DIR, 'monitor.state')
TOKENS_DB_PATH = os.path.join(APP_DIR, 'tokens.db')
HEARTBEAT_MAX_AGE = 120
# Right after a boot, files and heartbeats are stale for a while: nothing ran
# while the router was down, and the router has no clock battery, so jobs that
# run before NTP sets the time stamp their files 2020-12-31. The nightly
# scheduled reboot (02:00) leaves them 3-5 minutes stale, so age checks wait
# until the router has been up this long.
BOOT_GRACE = 600
WEB_FAILS_BEFORE_ALERT = 3  # watchdog.sh restarts it within a minute; only a lasting outage alerts
MAX_QUEUED_ALERTS = 200
WEEKLY_WEEKDAY = 6   # Sunday (time.localtime: Monday = 0)
WEEKLY_HOUR = 18

with open(os.path.join(APP_DIR, 'config.json')) as f:
    CONFIG = json.load(f)
ROOT_DIR = CONFIG.get('root_dir', APP_DIR + '-root')

log = logging.getLogger('monitor')
log.setLevel(logging.INFO)
_handler = logging.handlers.RotatingFileHandler(
    os.path.join(APP_DIR, 'monitor.log'), maxBytes=1024 * 1024, backupCount=1)
_handler.setFormatter(logging.Formatter('%(asctime)s %(message)s'))
log.addHandler(_handler)


def load_state():
    try:
        with open(STATE_PATH) as f:
            return json.load(f)
    except (IOError, ValueError):
        return {}


def save_state(state):
    tmp = STATE_PATH + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(state, f, indent=1, sort_keys=True)
    os.rename(tmp, STATE_PATH)


def file_age(path):
    try:
        return time.time() - os.stat(path).st_mtime
    except OSError:
        return None


def uptime():
    try:
        with open('/proc/uptime') as f:
            return float(f.read().split()[0])
    except (IOError, ValueError, IndexError):
        return None


def in_boot_grace():
    up = uptime()
    return up is not None and up < BOOT_GRACE


def fmt_duration(seconds):
    # 245 -> "4m 05s", 3845 -> "1h 04m 05s", 200000 -> "2d 7h 33m"
    s = int(max(0, seconds))
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m, s = divmod(s, 60)
    if d:
        return '%dd %dh %02dm' % (d, h, m)
    if h:
        return '%dh %02dm %02ds' % (h, m, s)
    return '%dm %02ds' % (m, s)


def fmt_age(age):
    # A file older than the current boot was written before a restart (and,
    # if very old, before the clock was set), so its age in years means nothing.
    up = uptime()
    if up is not None and age > up:
        return 'not since the router restarted %s ago' % fmt_duration(up)
    return fmt_duration(age) + ' ago'


def check_web(state):
    code = subprocess.Popen(
        ['curl', '-sk', '-m', '5', '-o', '/dev/null', '-w', '%{http_code}',
         'https://localhost:%d/' % CONFIG['port']],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE).communicate()[0].strip()
    fails = state.get('web_fails', 0)
    fails = 0 if code and code != '000' else fails + 1
    state['web_fails'] = fails
    if fails >= WEB_FAILS_BEFORE_ALERT:
        return 'web app not answering on port %d for %d minutes' % (CONFIG['port'], fails)
    return None


def check_heartbeat(path):
    age = file_age(path)
    if age is None:
        return 'no heartbeat file (%s) - daemon not running?' % path
    if age > HEARTBEAT_MAX_AGE and not in_boot_grace():
        return 'last heartbeat %s (limit %s) - daemon stopped or hung?' % (
            fmt_age(age), fmt_duration(HEARTBEAT_MAX_AGE))
    return None


def check_status_file(path, max_age):
    # Status files are one line: "<date> <time> <text>". A missing file just
    # means the job hasn't run yet (e.g. weekly cert-sync after an install).
    try:
        with open(path) as f:
            line = f.read().strip()
    except IOError:
        return None, None
    text = line.split(' ', 2)[2] if line.count(' ') >= 2 else line
    age = file_age(path)
    if max_age and age > max_age and not in_boot_grace():
        return 'last ran %s (limit %s)' % (fmt_age(age), fmt_duration(max_age)), text
    if 'failed' in text.lower():
        return 'last run failed: %s' % text, text
    return None, text


def check_log_watch(name, path, pattern, state):
    # Reports each new line matching pattern since the last run, as events.
    offsets = state.setdefault('log_offsets', {})
    try:
        size = os.stat(path).st_size
    except OSError:
        return []
    offset = offsets.get(name)
    if offset is None or offset > size:  # first run, or the log rotated
        offset = 0 if offset is not None else size
    events = []
    with open(path) as f:
        f.seek(offset)
        for line in f:
            if re.search(pattern, line):
                events.append('%s: %s' % (name, line.strip()))
        offsets[name] = f.tell()
    return events


def check_failed_actions(state):
    # Each activity row with ok=0 since the last run becomes one event. On the
    # first run, start from the newest row so old failures aren't re-sent.
    try:
        conn = sqlite3.connect(TOKENS_DB_PATH, timeout=10)
        try:
            newest = conn.execute("SELECT MAX(id) FROM activity").fetchone()[0] or 0
            last = state.get('last_activity_id')
            rows = [] if last is None else conn.execute(
                "SELECT ts, actor, action, profile_name, detail FROM activity "
                "WHERE ok = 0 AND id > ? ORDER BY id", (last,)).fetchall()
        finally:
            conn.close()
    except sqlite3.Error:
        return []
    state['last_activity_id'] = newest
    events = []
    for ts, actor, action, profile, detail in rows:
        try:
            detail = json.loads(detail).get('error', detail)  # schedule changes store JSON
        except (TypeError, ValueError, AttributeError):
            pass
        events.append('failed action: %s %s%s at %s - %s' % (
            actor, action, ' for ' + profile if profile else '',
            time.strftime('%H:%M', time.localtime(ts)), detail or 'no detail'))
    return events


def run_checks(state):
    # Returns ({check name: problem text}, [event texts]).
    monitor_cfg = CONFIG.get('monitor', {})
    problems = {}
    events = []

    problem = check_web(state)
    if problem:
        problems['web app'] = problem

    heartbeats = {'apply_daemon': os.path.join(ROOT_DIR, 'apply_daemon.heartbeat')}
    heartbeats.update(monitor_cfg.get('heartbeats', {}))
    for name, path in sorted(heartbeats.items()):
        problem = check_heartbeat(path)
        if problem:
            problems[name] = problem

    status_files = {'cert-sync': {'path': os.path.join(ROOT_DIR, 'cert-sync.status'), 'max_age': 0}}
    status_files.update(monitor_cfg.get('status_files', {}))
    last_status = state.setdefault('last_status_text', {})
    for name, spec in sorted(status_files.items()):
        problem, text = check_status_file(spec['path'], spec.get('max_age', 0))
        if problem:
            problems[name] = problem
        # One-off happenings worth an email: a forced DDNS update, or the block
        # page patch put back after a Safe Access update.
        if text and ('forced update' in text or 're-applied' in text) and text != last_status.get(name):
            events.append('%s: %s' % (name, text))
        if text:
            last_status[name] = text

    for name, spec in sorted(monitor_cfg.get('log_watches', {}).items()):
        events.extend(check_log_watch(name, spec['path'], spec['pattern'], state))

    events.extend(check_failed_actions(state))

    return problems, events


def weekly_recipients():
    # [(email, admin token)] for admin links that ticked the weekly email;
    # each gets their own copy, since the link at the bottom is personal.
    try:
        conn = sqlite3.connect(TOKENS_DB_PATH, timeout=10)
        try:
            return conn.execute(
                "SELECT email, token FROM admin_tokens WHERE weekly = 1 "
                "AND email IS NOT NULL AND email != '' ORDER BY created_at").fetchall()
        finally:
            conn.close()
    except sqlite3.Error:
        return []


def alert_recipients(weekly=False):
    # Admin links with an email (managed under Admin Access) that ticked
    # "Alert emails", or for the weekly summary, "Weekly usage email".
    query = "SELECT email FROM admin_tokens WHERE email IS NOT NULL AND email != '' AND %s = 1" % (
        'weekly' if weekly else 'alerts')
    try:
        conn = sqlite3.connect(TOKENS_DB_PATH, timeout=10)
        try:
            rows = conn.execute(query).fetchall()
        finally:
            conn.close()
    except sqlite3.Error:
        return []
    return sorted(set(r[0] for r in rows))


class VerifiedSMTP_SSL(smtplib.SMTP_SSL):
    # SRM's Python 2.7 smtplib predates SMTP_SSL's context argument, and its
    # stock SMTP_SSL wraps the socket without checking the server certificate
    # at all. This does the same connection with a verifying context
    # (certificate chain and hostname checked against the system CA bundle).
    def _get_socket(self, host, port, timeout):
        sock = socket.create_connection((host, port), timeout)
        sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
        self.file = smtplib.SSLFakeFile(sock)
        return sock


def send_email(recipients, alerts):
    host = socket.gethostname()
    subject = 'Reward Time on %s: %s' % (host, alerts[0][1] if len(alerts) == 1 else '%d alerts' % len(alerts))
    body = '\n'.join('%s  %s' % (time.strftime('%Y-%m-%d %H:%M', time.localtime(ts)), text)
                     for ts, text in alerts)
    return send_mail(recipients, subject, body)


def send_mail(recipients, subject, body, html=None):
    # config.json "smtp": {"host": "smtp.gmail.com", "port": 465,
    #                      "user": "...", "password": "<app password>"}
    smtp = CONFIG.get('smtp')
    if not smtp or not recipients:
        return False
    if html:
        msg = MIMEMultipart('alternative')
        msg.attach(MIMEText(body + '\n', 'plain', 'utf-8'))
        msg.attach(MIMEText(html, 'html', 'utf-8'))
    else:
        msg = MIMEText(body + '\n')
    msg['Subject'] = subject
    msg['From'] = smtp.get('from', smtp['user'])
    msg['To'] = ', '.join(recipients)
    server = VerifiedSMTP_SSL(smtp.get('host', 'smtp.gmail.com'), smtp.get('port', 465), timeout=20)
    try:
        server.login(smtp['user'], smtp['password'])
        server.sendmail(msg['From'], recipients, msg.as_string())
    finally:
        server.quit()
    return True


def minutes_text(m):
    hours, mins = divmod(int(m), 60)
    parts = []
    if hours:
        parts.append('%d hr%s' % (hours, '' if hours == 1 else 's'))
    if mins or not parts:
        parts.append('%d min' % mins)
    return ' '.join(parts)


def weekly_data(now):
    # The week's numbers: per-profile internet use, then per-person activity.
    since = now - 7 * 86400
    sa = sqlite3.connect(CONFIG['db_path'], timeout=10)
    try:
        usage = sa.execute(
            "SELECT profile.id, profile.name, SUM(t.normal_spent) + SUM(t.reward_spent), SUM(t.reward_spent) "
            "FROM profile JOIN config_group ON config_group.profile_id = profile.id "
            "LEFT JOIN config_group_hour_timespent t ON t.parent_id = config_group.id AND t.timestamp >= ? "
            "WHERE profile.visible = 1 AND profile.enable_blocktime = 1 AND profile.name NOT LIKE '$%' "
            "GROUP BY profile.id ORDER BY profile.name", (since,)).fetchall()
    finally:
        sa.close()
    conn = sqlite3.connect(TOKENS_DB_PATH, timeout=10)
    try:
        people = conn.execute(
            "SELECT actor, actor_kind, "
            "SUM(action IN ('grant', 'set_until') AND ok = 1), "
            "SUM(CASE WHEN action IN ('grant', 'set_until') AND ok = 1 AND minutes > 0 THEN minutes ELSE 0 END), "
            "SUM(action = 'revoke' AND ok = 1), SUM(action = 'pause' AND ok = 1), "
            "SUM(action = 'schedule_set' AND ok = 1), SUM(ok = 0) "
            "FROM activity WHERE ts >= ? GROUP BY actor ORDER BY actor", (since,)).fetchall()
    finally:
        conn.close()
    period = '%s - %s' % (time.strftime('%b %d', time.localtime(since)), time.strftime('%b %d', time.localtime(now)))
    return period, [(i, n, t or 0, r or 0) for i, n, t, r in usage], \
        [(a, k, g or 0, m or 0, rv or 0, pz or 0, sc or 0, f or 0) for a, k, g, m, rv, pz, sc, f in people]


def weekly_daily(now):
    # Per-day numbers for the chart: the 7 calendar days ending today (today
    # only up to now). Returns (days, devices, people): days are midnights,
    # devices [(profile id, name, [minutes used per day])] and people
    # [(who, [minutes granted per day])], each list leaving out anyone with
    # nothing all week.
    lt = time.localtime(now)
    days = [int(time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday - back, 0, 0, 0, 0, 0, -1)))
            for back in range(6, -1, -1)]
    index = dict((time.strftime('%Y-%m-%d', time.localtime(d)), i) for i, d in enumerate(days))

    def day_of(ts):
        return index.get(time.strftime('%Y-%m-%d', time.localtime(ts)))

    sa = sqlite3.connect(CONFIG['db_path'], timeout=10)
    try:
        rows = sa.execute(
            "SELECT profile.id, profile.name, t.timestamp, t.normal_spent + t.reward_spent "
            "FROM profile JOIN config_group ON config_group.profile_id = profile.id "
            "JOIN config_group_hour_timespent t ON t.parent_id = config_group.id AND t.timestamp >= ? "
            "WHERE profile.visible = 1 AND profile.enable_blocktime = 1 AND profile.name NOT LIKE '$%' ",
            (days[0],)).fetchall()
    finally:
        sa.close()
    devices = {}
    for pid, name, ts, minutes in rows:
        i = day_of(ts)
        if i is not None and minutes:
            devices.setdefault((pid, name), [0] * 7)[i] += minutes
    conn = sqlite3.connect(TOKENS_DB_PATH, timeout=10)
    try:
        rows = conn.execute(
            "SELECT actor, actor_kind, ts, minutes FROM activity WHERE ts >= ? AND ok = 1 "
            "AND action IN ('grant', 'set_until') AND minutes > 0", (days[0],)).fetchall()
    finally:
        conn.close()
    people = {}
    for actor, kind, ts, minutes in rows:
        i = day_of(ts)
        if i is not None:
            who = actor + (' (babysitter)' if kind == 'guest' else '')
            people.setdefault(who, [0] * 7)[i] += minutes
    return (days, [(pid, name, per_day) for (pid, name), per_day in devices.items()],
            sorted(people.items()))


def hours_text(minutes):
    # Short hours for chart labels: "25", "4.5", "0.3".
    hours = minutes / 60.0
    return '%d' % round(hours) if hours >= 9.95 else ('%.1f' % hours)


# Chart colours: devices in blues, greens and purples; the people granting
# time in warm colours, so the two kinds of column don't get mixed up.
DEVICE_COLOURS = ['#0a84ff', '#34c759', '#af52de', '#30b0c7', '#5856d6', '#8e8e93', '#00a37a', '#64d2ff',
                  '#a2845e', '#bf5af2']
PERSON_COLOURS = ['#ff9f0a', '#ff375f', '#ffcc00', '#ff6b35', '#d4a017']


def weekly_chart_html(now, days, devices, people, ink, muted, line, soft):
    # A column chart built from table cells (mail apps drop SVG and scripts):
    # for each day, a column of hours used stacked by device and a narrower
    # one of hours granted stacked by person, with the total above each.
    height, used_w, granted_w = 150, 20, 13
    totals = [sum(d[2][i] for d in devices) for i in range(7)]
    granted = [sum(p[1][i] for p in people) for i in range(7)]
    top = max(totals + granted + [60])
    small = 'font-size:10px;line-height:12px;color:%s;white-space:nowrap;' % muted

    def column(stack, total, width):
        # stack: [(minutes, colour)] top first, in the same order as the table under the chart.
        cells = ''.join(
            '<tr><td width="%d" height="%d" bgcolor="%s" style="width:%dpx;height:%dpx;line-height:%dpx;'
            'font-size:0;background:%s">&nbsp;</td></tr>' % (width, h, colour, width, h, h, colour)
            for h, colour in [(int(round(m * height / float(top))), c) for m, c in stack]
            if h > 0)
        label = '<tr><td align="center" style="%s">%s</td></tr>' % (small, hours_text(total) if total else '')
        return ('<td valign="bottom" style="padding:0 1px"><table cellpadding="0" cellspacing="0" width="%d" '
                'style="border-collapse:collapse">%s%s</table></td>' % (width, label, cells))

    cols, names = '', ''
    for i, day in enumerate(days):
        used = column([(d[2][i], DEVICE_COLOURS[n % len(DEVICE_COLOURS)]) for n, d in enumerate(devices)],
                      totals[i], used_w)
        gave = column([(p[1][i], PERSON_COLOURS[n % len(PERSON_COLOURS)]) for n, p in enumerate(people)],
                      granted[i], granted_w)
        cols += ('<td valign="bottom" height="%d" style="height:%dpx;padding:0 5px;border-bottom:1px solid %s">'
                 '<table cellpadding="0" cellspacing="0"><tr>%s%s</tr></table></td>' % (
                     height + 14, height + 14, ink, used, gave))
        names += '<td align="center" style="padding:4px 2px 0;%s">%s</td>' % (
            small, time.strftime('%a', time.localtime(day)) + '<br>' + str(time.localtime(day).tm_mday))

    # The numbers under the chart; each name's colour swatch doubles as the
    # chart's key.
    cell = 'padding:5px 7px;border-bottom:1px solid %s;white-space:nowrap;font-size:13px;text-align:right;' % line
    first = cell + 'text-align:left;'
    swatch = ('<span style="display:inline-block;width:10px;height:10px;border-radius:2px;background:%s">'
              '</span>&nbsp;')

    def row(name, per_day, colour=None, bold=False):
        style = 'font-weight:600;' if bold else ''
        return '<tr><td style="%s">%s%s</td>%s<td style="%s">%s</td></tr>' % (
            first + style, swatch % colour if colour else '', html_escape(name),
            ''.join('<td style="%s">%s</td>' % (cell + style, hours_text(m) if m else '&ndash;')
                    for m in per_day),
            cell + 'font-weight:600;', hours_text(sum(per_day)) if sum(per_day) else '&ndash;')

    def section(label):
        return ('<tr><td colspan="9" style="padding:9px 7px 4px;font-size:12px;font-weight:600;color:%s;'
                'background:%s">%s</td></tr>' % (muted, soft, label))

    heads = ''.join('<th style="%s">%s</th>' % (cell + 'color:%s;font-weight:600;' % muted,
                                                time.strftime('%a', time.localtime(d)))
                    for d in days)
    body = (section('Hours used') +
            ''.join(row(d[1], d[2], DEVICE_COLOURS[n % len(DEVICE_COLOURS)]) for n, d in enumerate(devices)) +
            row('All devices', totals, bold=True))
    if people:
        body += (section('Hours granted') +
                 ''.join(row(p[0], p[1], PERSON_COLOURS[n % len(PERSON_COLOURS)]) for n, p in enumerate(people)) +
                 row('Everyone', granted, bold=True))
    chart = ('<table cellpadding="0" cellspacing="0" style="border-collapse:collapse"><tr>%s</tr><tr>%s</tr>'
             '</table>' % (cols, names))
    keys = ('<table cellpadding="0" cellspacing="0" style="border-collapse:collapse;margin-top:14px;'
            'border:1px solid %s"><tr><th style="%s"></th>%s<th style="%s">Week</th></tr>%s</table>' % (
                line, first, heads, cell + 'color:%s;font-weight:600;' % muted, body))
    note = ('<p style="color:%s;font-size:12px;margin:8px 0 0">Hours per day. Wide column: time used, by device.'
            '<br>Narrow column: reward time granted, by who granted it.<br>Today counts up to %s.</p>' % (muted, time.strftime('%I:%M %p', time.localtime(now)).lstrip('0').lower()))
    return chart + keys + note


def card_order(token):
    # The recipient's card order from the app (profile ids), else the most
    # recently saved one, so the email lists devices the way their app does.
    try:
        conn = sqlite3.connect(TOKENS_DB_PATH, timeout=10)
        try:
            row = conn.execute("SELECT card_order FROM admin_tokens WHERE token = ? AND card_order IS NOT NULL",
                               (token,)).fetchone() if token else None
            row = row or conn.execute("SELECT card_order FROM admin_tokens WHERE card_order IS NOT NULL "
                                      "ORDER BY order_updated DESC LIMIT 1").fetchone()
        finally:
            conn.close()
        return json.loads(row[0]) if row else []
    except (sqlite3.Error, ValueError):
        return []


def app_link(section=''):
    # Opens the app (the installed web app on a phone) - optionally at a
    # section. No token in the link: the app remembers its own link on that
    # device (see LAUNCHER_PAGE in reward_server.py).
    base = CONFIG.get('public_url', '').rstrip('/')
    return '%s/%s' % (base, '#' + section if section else '') if base else None


def weekly_report(now, token=None):
    # (subject, plain text, html) for the 7 days up to now.
    period, usage, people = weekly_data(now)
    order = card_order(token)
    usage.sort(key=lambda u: (order.index(u[0]) if u[0] in order else len(order), u[1]))
    usage = [(name, total, reward) for _, name, total, reward in usage]
    subject = 'Reward Time weekly summary: %s' % period
    link = app_link('admin-access')

    text = ['REWARD TIME - WEEK OF %s' % period.upper(), '', 'INTERNET USE', '-' * 12]
    for name, total, reward in usage:
        text.append('  %-22s %-16s%s' % (name, minutes_text(total),
                                         'reward %s' % minutes_text(reward) if reward else ''))
    text += ['', 'ACTIVITY', '-' * 8]
    if not people:
        text.append('  Nothing this week.')
    for actor, kind, grants, minutes, revokes, pauses, schedules, failed in people:
        who = actor + (' (babysitter)' if kind == 'guest' else '')
        text.append('  %s' % who)
        if grants:
            text.append('    Reward time: %d grant%s, %s' % (grants, '' if grants == 1 else 's', minutes_text(minutes)))
        for count, label in ((revokes, 'Revokes'), (pauses, 'Pauses'), (schedules, 'Schedule changes'),
                             (failed, 'FAILED actions')):
            if count:
                text.append('    %s: %d' % (label, count))
    days, devices, givers = weekly_daily(now)
    devices.sort(key=lambda d: (order.index(d[0]) if d[0] in order else len(order), d[1]))
    text += ['', 'EACH DAY (hours used by device, granted by person)', '-' * 50]
    for i, day in enumerate(days):
        used = ', '.join('%s %s' % (name, hours_text(per_day[i])) for _, name, per_day in devices if per_day[i])
        gave = ', '.join('%s %s' % (who, hours_text(per_day[i])) for who, per_day in givers if per_day[i])
        text.append('  %s  used: %s' % (time.strftime('%a %d', time.localtime(day)), used or 'none'))
        if gave:
            text.append('          granted: %s' % gave)
    text += ['', 'Manage alerts and this weekly email under Admin Access:', link or '(open the app)']

    # Colours from the app: its blue accent and rounded, softly shaded blocks.
    # The header is outlined in blue rather than the app's dark title bar,
    # which looked heavy in light-themed mail apps.
    blue, ink, muted, line, soft = '#0a84ff', '#1c1c1e', '#6e6e73', '#e5e5ea', '#f2f2f7'
    # nowrap: on a narrow phone screen the tables scroll or zoom instead of
    # squeezing text onto several lines.
    cell = 'padding:7px 12px;border-bottom:1px solid %s;white-space:nowrap;' % line
    head = 'padding:7px 12px;text-align:left;color:%s;font-weight:600;background:%s;white-space:nowrap;' % (muted, soft)
    table = '<table cellpadding="0" cellspacing="0" style="border-collapse:collapse;font-size:14px;border:1px solid %s">' % line

    def h(text, url=None):
        label = html_escape(text) + (' &rsaquo;' if url else '')
        inner = ('<a href="%s" style="color:%s;text-decoration:none">%s</a>' % (html_escape(url), blue, label)
                 if url else label)
        return '<h3 style="margin:26px 0 8px;font-size:17px;color:%s">%s</h3>' % (blue, inner)

    rows_usage = ''.join(
        '<tr><td style="%s">%s</td><td style="%s">%s</td><td style="%s">%s</td><td style="%s">%s</td></tr>' % (
            cell + 'font-weight:600;', html_escape(name), cell, minutes_text(total), cell,
            minutes_text(reward) if reward else '&ndash;', cell, minutes_text(total // 7))
        for name, total, reward in usage)
    rows_people = ''.join(
        '<tr><td style="%s">%s</td><td style="%s">%s</td><td style="%s">%s</td><td style="%s">%s</td>'
        '<td style="%s">%s</td><td style="%s">%s</td></tr>' % (
            cell + 'font-weight:600;',
            html_escape(actor) + (' <span style="color:%s;font-weight:400">(babysitter)</span>' % muted
                                  if kind == 'guest' else ''),
            cell, ('%d &middot; %s' % (grants, minutes_text(minutes))) if grants else '&ndash;',
            cell, revokes or '&ndash;', cell, pauses or '&ndash;', cell, schedules or '&ndash;',
            cell + ('color:#ff3b30;font-weight:600;' if failed else ''), failed or '&ndash;')
        for actor, kind, grants, minutes, revokes, pauses, schedules, failed in people) or \
        '<tr><td style="%s" colspan="6">Nothing this week.</td></tr>' % cell

    home = app_link()
    icon = CONFIG.get('public_url', '').rstrip('/') + '/icon-192.png'
    title = ('<img src="%s" width="34" height="34" alt="" style="display:block;border:0;border-radius:8px">'
             % html_escape(icon))
    name = '<span style="color:%s;font-size:21px;font-weight:700">Reward Time</span>' % ink
    if home:  # the icon and name open the app
        title = '<a href="%s" style="text-decoration:none">%s</a>' % (html_escape(home), title)
        name = '<a href="%s" style="text-decoration:none">%s</a>' % (html_escape(home), name)
    header = (
        '<table cellpadding="0" cellspacing="0" width="100%%" style="border:4px solid %s;border-radius:12px">'
        '<tr><td style="padding:12px 14px;width:34px">%s</td>'
        '<td style="padding:12px 14px 12px 0">%s<div style="color:%s;font-size:13px;margin-top:2px">'
        'Week of %s</div></td></tr></table>' % (blue, title, name, muted, html_escape(period)))

    # A one-cell table rather than a padded inline link: Gmail doesn't make
    # room for an inline link's padding, so it overlapped the next line.
    button = ('<table cellpadding="0" cellspacing="0" style="margin:30px 0 12px"><tr>'
              '<td style="background:%s;border-radius:10px">'
              '<a href="%s" style="display:block;padding:12px 18px;color:#ffffff;text-decoration:none;'
              'font-weight:600;white-space:nowrap">Open Admin Access</a></td></tr></table>'
              # Two short lines: one long line would set the width of the whole
              # email (it's shrink-to-fit) and stretch the header past the tables.
              '<p style="color:%s;font-size:13px;margin:0">Opens the Reward Time app (the installed app on '
              'your phone)<br>to change alert emails or turn this weekly email off.</p>'
              % (blue, html_escape(link), muted)) \
        if link else '<p style="color:%s">Turn this off under Admin Access in the app.</p>' % muted
    # Everything sits in one shrink-to-fit table, so the header (width 100%%
    # of it) matches the widest table instead of the whole window.
    html = (
        '<table cellpadding="0" cellspacing="0" style="font-family:-apple-system,Segoe UI,Roboto,'
        'Helvetica,sans-serif;color:%s"><tr><td>%s'
        '%s%s<tr><th style="%s">Kid / device</th><th style="%s">Total</th><th style="%s">Reward</th>'
        '<th style="%s">Per day</th></tr>%s</table>'
        '%s%s<tr><th style="%s">Who</th><th style="%s">Grants</th><th style="%s">Revokes</th>'
        '<th style="%s">Pauses</th><th style="%s">Schedules</th><th style="%s">Failed</th></tr>%s</table>'
        '%s%s%s</td></tr></table>' % (ink, header,
                      h('Internet use'), table, head, head, head, head, rows_usage,
                      h('Activity', app_link('activity')), table, head, head, head, head, head, head,
                      rows_people, h('Each day'),
                      weekly_chart_html(now, days, devices, givers, ink, muted, line, soft), button))
    return subject, '\n'.join(text), html


def maybe_send_weekly(state, now):
    lt = time.localtime(now)
    week = time.strftime('%Y-%W', lt)
    if lt.tm_wday != WEEKLY_WEEKDAY or lt.tm_hour < WEEKLY_HOUR or state.get('weekly_sent') == week:
        return
    sent = state.setdefault('weekly_sent_to', {})
    if sent.get('week') != week:
        sent.clear()
        sent['week'] = week
    for email, token in weekly_recipients():
        if sent.get(email):
            continue  # already got this week's copy (an earlier run failed part-way)
        try:
            send_mail([email], *weekly_report(now, token))
            sent[email] = True
            log.info('weekly summary sent to %s', email)
        except Exception as exc:
            log.info('could not send weekly summary to %s (will retry): %s', email, exc)
            return
    state['weekly_sent'] = week


def main():
    state = load_state()
    now = int(time.time())
    problems, events = run_checks(state)

    active = state.get('problems', {})
    since = state.get('problem_since', {})
    new_alerts = []
    for name, text in sorted(problems.items()):
        if name not in active:
            new_alerts.append('PROBLEM %s: %s' % (name, text))
            since[name] = now
    for name in sorted(active):
        if name not in problems:
            lasted = ' after %s' % fmt_duration(now - since[name]) if name in since else ''
            new_alerts.append('RECOVERED %s%s (was: %s)' % (name, lasted, active[name]))
    new_alerts.extend('EVENT ' + e for e in events)
    state['problems'] = problems
    state['problem_since'] = dict((n, t) for n, t in since.items() if n in problems)

    queue = state.get('queue', []) + [[now, a] for a in new_alerts]
    for _, text in [[now, a] for a in new_alerts]:
        log.info(text)
    if queue:
        try:
            if send_email(alert_recipients(), queue):
                queue = []
        except Exception as exc:
            log.info('could not send alert email (will retry): %s', exc)
    state['queue'] = queue[-MAX_QUEUED_ALERTS:]
    maybe_send_weekly(state, now)
    state['last_run'] = now
    save_state(state)


def test_email():
    recipients = alert_recipients()
    if not CONFIG.get('smtp'):
        print('No "smtp" section in config.json - run set-alert-email.sh first.')
        return 1
    if not recipients:
        print('No admin link has an email with "Alert emails" ticked - set one under Admin Access.')
        return 1
    send_email(recipients, [[int(time.time()), 'Test alert - email alerts are working']])
    print('Sent a test alert to: %s' % ', '.join(recipients))
    return 0


if __name__ == '__main__':
    if sys.argv[1:] == ['--test-email']:
        sys.exit(test_email())
    if sys.argv[1:] == ['--weekly-preview']:
        subject, text, html = weekly_report(int(time.time()))
        print(subject + '\n\n' + text)
        sys.exit(0)
    if sys.argv[1:2] == ['--weekly-now']:
        # Sends now - for testing, so it must name who it goes to:
        #   --weekly-now EMAIL   just that opted-in admin
        #   --weekly-now --all   everyone opted in (what Sunday does)
        recipients = weekly_recipients()
        if sys.argv[2:] != ['--all']:
            if len(sys.argv) != 3:
                sys.exit('usage: monitor.py --weekly-now EMAIL | --weekly-now --all')
            recipients = [r for r in recipients if r[0] == sys.argv[2]]
        if not recipients:
            sys.exit('No matching admin link has both an email and "Weekly usage email" ticked.')
        for email, token in recipients:
            send_mail([email], *weekly_report(int(time.time()), token))
            print('Sent the weekly summary to: %s' % email)
        sys.exit(0)
    main()
