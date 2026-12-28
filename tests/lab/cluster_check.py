#!/usr/bin/env python3
"""Checks the security event log on a Jahia cluster of a Cortex lab.

Usage: cluster_check.py LAB LAB_DIR PROCESSING_URL BROWSING_URL BALANCER_URL

The script acts as the user that cluster-user.groovy creates, and reads the secret of that user
from LAB_DIR. It saves settings on one node and reads them on the other one. It reads the log file
and the configuration file of each node with `cortex-lab exec`. It restores the settings at the end.
"""
import base64
import json
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

USER = 'siemcluster'
PID = 'org.jahia.community.securityeventlog'
NODES = {'processing': 'jahia-processing', 'browsing': 'jahia-browsing-1'}
WAIT_SECONDS = 60
SETTINGS = '''{ securityEventLog { settings {
  enabled logFile retentionDays maxFileSizeMb maxTotalSizeMb queueSize clientIpHeader
  trustedProxies watchedRequests logFailedLoginName invalidKeys } } }'''
SAVE = '''mutation ($enabled: Boolean, $retentionDays: Int) { securityEventLog {
  saveSettings(enabled: $enabled, retentionDays: $retentionDays) {
    saved changedKeys errors { key item } } } }'''

results = []


def check(name, passed, detail=''):
    results.append(passed)
    print('%-4s %s%s' % ('PASS' if passed else 'FAIL', name, (' - ' + detail) if detail else ''))


def read_secret(lab_dir, name):
    with open('%s/%s' % (lab_dir, name)) as handle:
        return handle.read().strip()


class Node:
    """One node of the cluster: its URL, its Docker service and the credentials of the test user."""

    def __init__(self, lab, name, url, secret):
        self.lab = lab
        self.name = name
        self.url = url.rstrip('/')
        self.service = NODES.get(name)
        token = base64.b64encode(('%s:%s' % (USER, secret)).encode()).decode()
        self.headers = {'Authorization': 'Basic ' + token}

    def request(self, path, data=None, headers=None, with_user=True):
        """Returns the HTTP status and the body of a call. A redirect is an answer, not a new call."""
        all_headers = dict(self.headers) if with_user else {}
        all_headers.update(headers or {})
        request = urllib.request.Request(self.url + path, data=data, headers=all_headers)
        opener = urllib.request.build_opener(NoRedirect)
        try:
            with opener.open(request, timeout=30) as answer:
                return answer.status, answer.read().decode('utf-8', 'replace')
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode('utf-8', 'replace')

    def graphql(self, query, variables=None):
        body = json.dumps({'query': query, 'variables': variables or {}}).encode()
        status, text = self.request('/modules/graphql', body, self.json_headers())
        if status != 200:
            raise RuntimeError('GraphQL on %s: HTTP %s' % (self.name, status))
        answer = json.loads(text)
        if answer.get('errors'):
            raise RuntimeError('GraphQL on %s: %s' % (self.name, answer['errors'][0].get('message')))
        return answer['data']['securityEventLog']

    def json_headers(self):
        """The API of Jahia answers a call of its own pages: the origin is the one of the node."""
        return {'Content-Type': 'application/json', 'Origin': self.url}

    def settings(self):
        return self.graphql(SETTINGS)['settings']

    def save(self, **change):
        return self.graphql(SAVE, change)['saveSettings']

    def shell(self, command):
        """Runs a command in the container of the node and returns its output."""
        done = subprocess.run(
            ['cortex-lab', 'exec', '--name', self.lab, '--service', self.service, '--', 'sh', '-c', command],
            capture_output=True, text=True, timeout=60, check=False)
        return done.stdout

    def log_lines(self, log_file):
        return [line for line in self.shell('cat %s 2>/dev/null' % log_file).splitlines() if line.strip()]

    def events_after(self, log_file, count):
        events = []
        for line in self.log_lines(log_file)[count:]:
            try:
                events.append(json.loads(line))
            except ValueError:
                events.append({'eventType': 'NOT_JSON'})
        return events

    def stored(self, key):
        """Returns the value of a key in the configuration file of the node, or None."""
        text = self.shell('cat "$(find / -name %s.cfg -path "*karaf/etc*" 2>/dev/null | head -n 1)"' % PID)
        for line in text.splitlines():
            name, _, value = line.partition('=')
            if name.strip() == key:
                return value.strip()
        return None

    def failed_login(self, lab_dir):
        form = urllib.parse.urlencode({'username': USER, 'password': read_secret(lab_dir, 'wrong-password.txt')})
        self.request('/cms/login', form.encode(), with_user=False)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def wait_for(read, expected):
    """Returns the seconds until read() gives the expected value, or None after WAIT_SECONDS."""
    start = time.time()
    while time.time() - start < WAIT_SECONDS:
        if read() == expected:
            return round(time.time() - start, 1)
        time.sleep(1)
    return None


def of_type(events, event_type):
    return [event for event in events if event.get('eventType') == event_type]


def check_save(source, target, log_file, days):
    """A save on one node: the other node has the value, and only the first one records the save."""
    before = {node.name: len(node.log_lines(log_file)) for node in (source, target)}
    answer = source.save(retentionDays=days)
    check('save on the %s node' % source.name, answer['saved'] and answer['changedKeys'] == ['retentionDays'],
          json.dumps(answer))
    seconds = wait_for(lambda: target.settings()['retentionDays'], days)
    check('the %s node reads the value that the %s node saved' % (target.name, source.name),
          seconds is not None, 'after %s s' % seconds if seconds is not None else 'not after %s s' % WAIT_SECONDS)
    for node in (source, target):
        seconds = wait_for(lambda node=node: node.stored('retentionDays'), str(days))
        check('the configuration file of the %s node has the value' % node.name, seconds is not None,
              'retentionDays = %s' % node.stored('retentionDays'))
    time.sleep(2)
    saved = of_type(source.events_after(log_file, before[source.name]), 'AUDIT_LOG_SETTINGS_SAVED')
    detail = saved[0].get('detail', {}) if saved else {}
    check('the %s node records the save, with the user and the new value' % source.name,
          len(saved) == 1 and saved[0].get('actor') == USER and str(detail.get('new.retentionDays')) == str(days),
          '%d event(s)' % len(saved))
    others = target.events_after(log_file, before[target.name])
    check('the %s node records no second save event' % target.name,
          not of_type(others, 'AUDIT_LOG_SETTINGS_SAVED'),
          'its new events: %s' % sorted({event.get('eventType') for event in others}))


def check_switch(source, target, log_file, lab_dir):
    """The log turned off on one node stops the record on the other node, and on again starts it."""
    answer = source.save(enabled=False)
    check('the %s node turns the log off' % source.name, answer['saved'], json.dumps(answer))
    seconds = wait_for(lambda: target.settings()['enabled'], False)
    check('the %s node reads that the log is off' % target.name, seconds is not None)
    time.sleep(2)
    before = len(target.log_lines(log_file))
    target.failed_login(lab_dir)
    time.sleep(3)
    check('the %s node records no failed login while the log is off' % target.name,
          not of_type(target.events_after(log_file, before), 'LOGIN_FAILURE'))
    answer = source.save(enabled=True)
    check('the %s node turns the log on' % source.name, answer['saved'], json.dumps(answer))
    seconds = wait_for(lambda: target.settings()['enabled'], True)
    check('the %s node reads that the log is on' % target.name, seconds is not None)
    time.sleep(2)
    before = len(target.log_lines(log_file))
    target.failed_login(lab_dir)
    seconds = wait_for(lambda: len(of_type(target.events_after(log_file, before), 'LOGIN_FAILURE')), 1)
    check('the %s node records a failed login when the log is on again' % target.name, seconds is not None)


def main():
    lab, lab_dir, processing_url, browsing_url, balancer_url = sys.argv[1:6]
    secret = read_secret(lab_dir, 'password.txt')
    processing = Node(lab, 'processing', processing_url, secret)
    browsing = Node(lab, 'browsing', browsing_url, secret)
    balancer = Node(lab, 'balancer', balancer_url, secret)

    first = processing.settings()
    log_file = first['logFile']
    check('the two nodes give the same settings', browsing.settings() == first)
    check('the load balancer gives the same settings', balancer.settings() == first)
    check('no stored value is refused', first['invalidKeys'] == [], str(first['invalidKeys']))
    for node in (processing, browsing, balancer):
        status, _ = node.request('/modules/security-event-log/javascript/apps/remoteEntry.js')
        check('the %s node serves the code of the screen' % node.name, status == 200, 'HTTP %s' % status)
        status, text = node.request('/modules/graphql', json.dumps({'query': SETTINGS}).encode(),
                                    node.json_headers(), with_user=False)
        check('the %s node gives no settings without a user' % node.name, '"retentionDays"' not in text,
              'HTTP %s' % status)
    for node in (processing, browsing):
        check('the %s node has its own log file' % node.name, len(node.log_lines(log_file)) > 0, log_file)

    original = first['retentionDays']
    try:
        check_save(browsing, processing, log_file, original + 7)
        check_save(processing, browsing, log_file, original + 11)
        check_switch(processing, browsing, log_file, lab_dir)
        check_switch(browsing, processing, log_file, lab_dir)
    finally:
        processing.save(enabled=first['enabled'], retentionDays=original)
        seconds = wait_for(lambda: browsing.settings()['retentionDays'], original)
        check('the settings are restored on the two nodes', seconds is not None)

    print('%d checks, %d failed' % (len(results), results.count(False)))
    return 0 if all(results) else 1


if __name__ == '__main__':
    sys.exit(main())
