# browser.py|client/internal/meshagent/testdata/site/browser.py|rev 5.0.2
"""Disposable QEMU browser. Drive the shipped UI at its two pinned origins."""
import ctypes as c
import json
from pathlib import Path
import sys
import time

P, I, S = c.c_void_p, c.c_int, c.c_char_p
wk = c.CDLL('libwebkit2gtk-4.1.so.0')


def bind(name, result, *args):
    method = getattr(wk, name)
    method.restype = result
    method.argtypes = args
    return method


bind('gtk_init', None, P, P)(None, None)
context = bind('webkit_web_context_get_default', P)()
# Exact generated server leaf for each host. No blanket TLS exceptions.
for name in ('arm-a.mesh.test', 'arm-b.mesh.test'):
    pem = Path('/run/site-pins', name + '.pem').read_bytes()
    pin = bind('g_tls_certificate_new_from_pem', P, S, c.c_ssize_t, P)(pem, -1, None)
    if not pin:
        raise ValueError('missing site TLS pin')
    bind('webkit_web_context_allow_tls_certificate_for_host', None, P, P, S)(context, pin, name.encode())


# Keep one dedicated page per origin. Cross-origin navigation starts
# another isolated WebKit process under COOP. A real operator can switch
# between two windows without invalidating either origin's browser state.
def create():
    window = bind('gtk_window_new', P, I)(0)
    view = bind('webkit_web_view_new_with_context', P, P)(context)
    settings = bind('webkit_web_view_get_settings', P, P)(view)
    bind('webkit_settings_set_hardware_acceleration_policy', None, P, I)(settings, 2)
    bind('gtk_window_set_default_size', None, P, I, I)(window, 550, 340)
    bind('gtk_container_add', None, P, P)(window, view)
    bind('gtk_widget_show_all', None, P)(window)
    return window, view


load = bind('webkit_web_view_load_uri', None, P, S)
step = bind('gtk_main_iteration_do', I, I)
title = bind('webkit_web_view_get_title', S, P)
pending = bind('gtk_events_pending', I)
loading = bind('webkit_web_view_is_loading', I, P)
run = bind('webkit_web_view_evaluate_javascript', None, P, S, c.c_ssize_t, S, S, P, P, P)
script = Path('exercise.js').read_text()
present = bind('gtk_window_present', None, P)
stop = bind('webkit_web_view_stop_loading', None, P)
destroy = bind('gtk_widget_destroy', None, P)
windows = {}


def wait(view, condition):
    end = time.monotonic() + 50
    while time.monotonic() < end:
        for _ in range(64):
            step(0)
            if not pending():
                break
        current = (title(view) or b'').decode()
        if condition(current):
            return current
        time.sleep(.004)
    raise TimeoutError('browser operation did not complete, loading=' + str(loading(view)))


try:
    for serial, line in enumerate(sys.stdin):
        job = json.loads(line)
        origin = job['origin']
        if origin not in ('https://arm-a.mesh.test:54001', 'https://arm-b.mesh.test:54002'):
            raise ValueError('unexpected fixture origin')
        if origin not in windows:
            window, view = windows[origin] = create()
            load(view, (origin + '/v5/sites').encode())
            wait(view, lambda text: text == 'NetBranch | Site Manager' and not loading(view))
        window, view = windows[origin]
        present(window)
        marker = f'SITE{serial}:'
        js = script + '\nexecute(' + json.dumps(job) + ',' + json.dumps(marker) + ');'
        run(view, js.encode(), -1, None, None, None, None, None)
        result = wait(view, lambda text: text.startswith(marker))
        print(result[len(marker):], flush=True)
finally:
    # Cancel outstanding navigations on timeout, malformed output or EOF.
    for window, view in windows.values():
        stop(view)
        destroy(window)
