"""Match the exact Playwright chat outcomes in both UI entry points."""

# Keep the source file in the identity. A same-named test in another suite
# cannot prove that an authorized console and the standalone surface both ran.
def require_chat_cases(cases):
    required_chat = {
        ('chat.spec.js', 'administrator sends text and hostile content remains text'),
        ('control-chat.spec.js', 'PatternFly console chat sends hostile text safely without leaving device administration'),
        ('control-chat.spec.js', 'console 429 survives manual refresh, navigation and visibility changes until Retry-After'),
    }
    for surface in ('standalone', 'console'):
        for action in (
            '429 holds an unconfirmed send for one minute and a network failure keeps the same IDs',
            'chat downloads hostile file content as inert bytes with a safe basename',
            'stale chat context rejects a prepared upload before publication',
            'stale chat context rejects a resumed upload before publication',
            'only displayed chat tails acknowledge and only outgoing rows show receipts',
            'long inbox and message history remain navigable after new messages',
        ):
            required_chat.add(('control-chat.spec.js', f'{action} on {surface}'))
    actual = [(case.get('classname'), case.get('name')) for case in cases]
    if any(actual.count(case) != 1 for case in required_chat):
        raise ValueError('Each required chat scenario must run once on its own surface')
