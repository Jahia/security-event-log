#!/usr/bin/env python3
"""Uses the settings screen with the keyboard while Orca reads it, and checks what Orca says.

Usage: scenario.py BASE_URL, in the container of session.sh.

The scenario starts Chromium and drives it with the Chrome DevTools protocol, through a pipe that
only the two processes hold. The container shares the network of the machine, so no port is open.
The protocol only loads the pages, signs the user in and reads the state of the page. xdotool sends each key, as a keyboard does, so Orca reacts as it does for a person. Orca
writes each phrase that it speaks to its debug file, and the scenario reads the phrases there.
"""
import fcntl
import json
import os
import re
import subprocess
import sys
import time

BASE = sys.argv[1].rstrip('/')
ORCA_LOG = '/out/orca-debug.log'
CHROMIUM = ['chromium', '--no-sandbox', '--force-renderer-accessibility', '--no-first-run', '--disable-gpu',
            '--disable-dev-shm-usage', '--remote-debugging-pipe', '--user-data-dir=/tmp/chrome',
            '--window-size=1380,1060', '--window-position=0,0', 'about:blank']
# Chromium reads the commands on the descriptor 3 and writes the answers on the descriptor 4.
BROWSER_READS, BROWSER_WRITES = 3, 4
FIRST_FREE_DESCRIPTOR = 10
USER = 'siemcluster'
SPEECH = re.compile(r"SPEECH OUTPUT: '(.*?)'\s*(?:\{.*\}|None)?\s*$")
# Orca also speaks each key that the user presses. These phrases say nothing about the screen.
KEY_ECHO = re.compile(r'^(left control|left shift|tab|return|space|[a-z0-9]) $')
# In seconds: the silence that ends a step, and the longest wait for the first phrase after the pause.
SILENCE = 1.5
LONGEST_WAIT = 10
SCREEN_TITLE = 'Security event log heading level 2.'
# The labels of the fields, in the order of the Tab key.
FIELDS = [
    'Record the security events check box',
    'Record the user name of a failed login check box',
    'Largest size of the active file, in megabytes entry',
    'Days that an old file is kept entry',
    'Largest total size of the old files, in megabytes entry',
    'Events that can wait for the disk entry',
    'HTTP header that gives the client address entry',
    'Trusted proxies entry',
    'Requests to record entry',
    'Save push button.',
    'Undo my changes push button grayed.',
]
# What Orca must say at some time of the scenario. The order of a status message and of the
# description of a field can change, so only the order of the fields is checked.
EXPECTED = [
    ('the title of the screen', SCREEN_TITLE),
    ('the heading of a section', 'Log files heading level 3.'),
    ('the region of a section', 'region Log files'),
    ('the check box, not checked', 'not checked'),
    ('a required field', 'Days that an old file is kept entry 0 selected required.'),
    ('the hint of a field', 'The module deletes an old file after this number of days.'),
    ('the error of a field, before its hint', 'Type a whole number from 0 to 36500. Required.'),
    ('the message of a refused save', '1 value is not valid. The settings are not saved.'),
    ('the state of a field that is not valid', 'invalid'),
    ('the question before a risky save', 'Confirm this change'),
    ('the answer that changes nothing', 'Go back without saving push button.'),
    ('the reason of the question', 'the module can delete old log files at once'),
    ('the answer that saves', 'Save this change push button.'),
    ('the message after the answer that changes nothing', 'Nothing is saved. Your changes are still in the form.'),
    ('the message during a save', 'The settings are being saved.'),
    ('the message after a save', 'The settings are saved.'),
]
# The loading message stays on the screen for less than a second. Orca says it only when the load
# is slow enough, so its absence is a note and not a failure.
SHORT_LIVED = [('the loading message', 'The settings are loading.')]
steps = []


def start_chromium():
    """Starts Chromium. Returns the file of the commands and the file of the answers."""
    def pipe():
        # The numbers 3 and 4 must stay free for the browser.
        ends = os.pipe()
        moved = [fcntl.fcntl(end, fcntl.F_DUPFD_CLOEXEC, FIRST_FREE_DESCRIPTOR) for end in ends]
        for end in ends:
            os.close(end)
        return moved

    commands_out, commands_in = pipe()
    answers_out, answers_in = pipe()

    def give_the_pipe():
        os.dup2(commands_out, BROWSER_READS)
        os.dup2(answers_in, BROWSER_WRITES)

    with open('/out/chromium.log', 'wb') as log:
        subprocess.Popen(CHROMIUM, stdout=log, stderr=log, preexec_fn=give_the_pipe,
                         pass_fds=(BROWSER_READS, BROWSER_WRITES))
    os.close(commands_out)
    os.close(answers_in)
    return os.fdopen(commands_in, 'wb', 0), os.fdopen(answers_out, 'rb')


class Page:
    """The page of Chromium, through the Chrome DevTools protocol."""

    def __init__(self):
        self.commands, self.answers = start_chromium()
        self.number = 0
        self.session = None
        page = self.first_page()
        self.session = self.call('Target.attachToTarget', targetId=page, flatten=True)['sessionId']

    def first_page(self, seconds=60):
        end = time.time() + seconds
        while time.time() < end:
            for target in self.call('Target.getTargets')['targetInfos']:
                if target['type'] == 'page':
                    return target['targetId']
            time.sleep(1)
        raise RuntimeError('Chromium has no page: read chromium.log')

    def receive(self):
        """Returns the next message. A zero byte ends each message."""
        message = bytearray()
        while True:
            byte = self.answers.read(1)
            if not byte:
                raise RuntimeError('Chromium closed the pipe: read chromium.log')
            if byte == b'\0':
                return json.loads(message.decode('utf-8'))
            message += byte

    def call(self, method, **params):
        self.number += 1
        command = {'id': self.number, 'method': method, 'params': params}
        if self.session:
            command['sessionId'] = self.session
        self.commands.write(json.dumps(command).encode('utf-8') + b'\0')
        while True:
            answer = self.receive()
            if answer.get('id') == self.number:
                return answer.get('result', {})

    def run(self, expression):
        result = self.call('Runtime.evaluate', expression=expression, awaitPromise=True, returnByValue=True)
        return result.get('result', {}).get('value')

    def wait(self, expression, seconds=120):
        end = time.time() + seconds
        while time.time() < end:
            if self.run(expression):
                return True
            time.sleep(1)
        return False

    def value(self, name):
        return self.run("document.getElementById('sel-%s').value" % name)

    def focus(self):
        return self.run("document.activeElement && (document.activeElement.id"
                        " || document.activeElement.getAttribute('data-sel-role'))")


def log_size():
    try:
        with open(ORCA_LOG, 'rb') as handle:
            handle.seek(0, 2)
            return handle.tell()
    except OSError:
        return 0


def spoken_since(offset):
    try:
        with open(ORCA_LOG, 'rb') as handle:
            handle.seek(offset)
            text = handle.read().decode('utf-8', 'replace')
    except OSError:
        return []
    phrases = [match.group(1) for match in map(SPEECH.search, text.splitlines()) if match]
    return [phrase for phrase in phrases if phrase.strip() and not KEY_ECHO.match(phrase)]


def wait_for_orca(offset, pause):
    """Waits for the pause, then until Orca spoke and is silent. Returns what Orca said.

    Orca can take more time than the pause. The next key would then come too early, and what Orca says
    would go to the wrong step. A step in which Orca says nothing ends after LONGEST_WAIT."""
    time.sleep(pause)
    limit = time.monotonic() + LONGEST_WAIT
    said = spoken_since(offset)
    while time.monotonic() < limit:
        time.sleep(SILENCE)
        now = spoken_since(offset)
        if now and len(now) == len(said):
            break
        said = now
    return spoken_since(offset)


def step(name, action, pause=2):
    """Runs an action, waits for Orca, and keeps what it said."""
    offset = log_size()
    action()
    said = wait_for_orca(offset, pause)
    steps.append({'step': name, 'said': said})
    print('== %s' % name)
    for phrase in said:
        print('   %s' % phrase)
    return said


def keys(*names):
    subprocess.run(['xdotool', 'key', '--delay', '120'] + list(names), check=False)


def type_text(text):
    subprocess.run(['xdotool', 'type', '--delay', '60', text], check=False)


def replace_value(text):
    keys('ctrl+a')
    type_text(text)


def sign_in(page):
    page.call('Page.navigate', url=BASE + '/cms/login')
    time.sleep(4)
    with open('/lab/password.txt') as handle:
        secret = handle.read().strip()
    page.run('''fetch('/cms/login', {method: 'POST', credentials: 'include', redirect: 'manual',
        body: new URLSearchParams({username: %s, password: %s})}).then(answer => answer.status)'''
             % (json.dumps(USER), json.dumps(secret)))


def use_the_screen(page):
    def load():
        page.call('Page.navigate', url=BASE + '/jahia/administration/securityEventLog')
        if not page.wait("Boolean(document.getElementById('sel-enabled'))"):
            raise RuntimeError('the screen did not load: ' + str(page.run('document.title')))

    step('the page loads', load, 8)
    print('title: %s' % page.run('document.title'))
    retention, queue = page.value('retentionDays'), page.value('queueSize')
    if retention != '0':
        raise RuntimeError('the scenario needs retentionDays = 0, and the lab has %s' % retention)

    # A click in the margin of the page moves the focus of the browser from its address bar to the page.
    subprocess.run(['xdotool', 'mousemove', '1300', '700', 'click', '1'], check=False)
    time.sleep(2)
    # The key h of Orca goes to the next heading. The scenario stops on the title of the screen.
    for number in range(1, 9):
        if SCREEN_TITLE in step('key h, heading %d' % number, lambda: keys('h')):
            break
    # Two headings of sections, then back to the title, so that Tab starts at the first field.
    step('key h, the first section', lambda: keys('h'))
    step('key h, the second section', lambda: keys('h'))
    # The arrow keys of Orca read the lines under the heading: the facts about the files.
    for number in range(1, 7):
        step('Down, line %d of the section' % number, lambda: keys('Down'))
    step('Shift+h three times, back to the title', lambda: keys('shift+h', 'shift+h', 'shift+h'), 6)
    step('Tab to the first field', lambda: keys('Tab'))
    step('Space clears the check box', lambda: keys('space'))
    step('Space checks it again', lambda: keys('space'))
    for number in range(2, len(FIELDS) + 1):
        step('Tab to control %d' % number, lambda: keys('Tab'))

    # Seven times Shift+Tab from the second button gives the field of the days.
    step('back to the field of the days', lambda: keys('shift+Tab', 'shift+Tab', 'shift+Tab', 'shift+Tab',
                                                       'shift+Tab', 'shift+Tab', 'shift+Tab'), 6)
    print('focus: %s' % page.focus())
    step('a value that is not valid, then Enter', lambda: (replace_value('abc'), keys('Return')), 8)
    print('focus: %s' % page.focus())
    step('away from the field and back', lambda: keys('shift+Tab', 'Tab'), 6)
    step('a value that can delete files, then Enter', lambda: (replace_value('90'), keys('Return')), 8)
    print('focus: %s' % page.focus())
    step('Tab to the other answer', lambda: keys('Tab'), 6)
    step('Shift+Tab, then Enter on the answer that changes nothing', lambda: keys('shift+Tab', 'Return'), 8)
    print('focus: %s' % page.focus())

    def harmless_value():
        # The focus is on the button Save again. The field of the days is six controls before it.
        keys('shift+Tab', 'shift+Tab', 'shift+Tab', 'shift+Tab', 'shift+Tab', 'shift+Tab')
        replace_value(retention)
        keys('Tab', 'Tab')
        replace_value(str(int(queue) + 1))
        keys('Return')

    step('the days as before and a change of the queue size, then Enter', harmless_value, 10)
    step('the first queue size again, then Enter', lambda: (replace_value(queue), keys('Return')), 10)
    # The form keeps what was typed. A new load of the page gives what Jahia stored.
    load()
    end = (page.value('retentionDays'), page.value('queueSize'))
    print('stored at the end: retentionDays=%s queueSize=%s' % end)
    if end != (retention, queue):
        raise RuntimeError('the scenario did not save the first settings again: restore them by hand')


def check(spoken):
    """Compares what Orca said with what a user needs to hear. Returns the number of failures."""
    failures = 0
    text = '\n'.join(spoken)
    for name, phrase in EXPECTED:
        found = phrase in text
        failures += 0 if found else 1
        print('%-4s Orca says %s: "%s"' % ('PASS' if found else 'FAIL', name, phrase))
    for name, phrase in SHORT_LIVED:
        print('%-4s Orca says %s: "%s"' % ('PASS' if phrase in text else 'NOTE', name, phrase))
    positions = [text.find(label) for label in FIELDS]
    in_order = all(position >= 0 for position in positions) and positions == sorted(positions)
    failures += 0 if in_order else 1
    print('%-4s Orca says the %d controls in the order of the screen' % ('PASS' if in_order else 'FAIL', len(FIELDS)))
    if not in_order:
        print('     not said: %s' % [label for label, position in zip(FIELDS, positions) if position < 0])
    raw_key = [phrase for phrase in spoken if re.search(r'\b(status|error|field|confirm)\.[a-zA-Z]', phrase)]
    failures += 1 if raw_key else 0
    print('%-4s Orca says no key of a text in place of the text%s' % ('FAIL' if raw_key else 'PASS', ' ' + str(raw_key) if raw_key else ''))
    permissions = re.findall(r'[rwx-]{9}\S*', text)
    apart = bool(permissions) and all(len(found) == 9 for found in permissions)
    failures += 0 if apart else 1
    print('%-4s Orca says the permissions of the files apart from their note %s' % ('PASS' if apart else 'FAIL', permissions))
    return failures


def main():
    start = log_size()
    page = Page()
    # Orca needs the window of the browser before the first key.
    time.sleep(6)
    page.call('Page.enable')
    sign_in(page)
    subprocess.run('xdotool search --onlyvisible --class chromium | head -n 1 | xargs -r xdotool windowactivate',
                   shell=True, check=False)
    try:
        use_the_screen(page)
    finally:
        # The license of a lab counts the open sessions: the scenario closes its own.
        page.call('Page.navigate', url=BASE + '/cms/logout')
        time.sleep(3)
    spoken = spoken_since(start)
    with open('/out/transcript.json', 'w') as handle:
        json.dump(steps, handle, indent=2)
    with open('/out/transcript.txt', 'w') as handle:
        handle.write('\n'.join(spoken) + '\n')
    failures = check(spoken)
    print('%d phrases, %d checks failed' % (len(spoken), failures))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
