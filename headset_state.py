"""Offline interpretation of sequential headset and transmitter observations.

Labels describe sampled state only. They do not measure audibility or record
the radio commands that led to a state. Never combine separate capture runs.
"""


def _number(value):
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError:
            return None
    return value if type(value) is int else None


def classify_snapshot(d):
    """Classify one headset observation. Equal cursor reads can alias a ring wrap."""
    if d.get('ull_active') == 0 and d.get('ull_stream') in (0, 1):
        return 'stream_idle'
    if 'afe_bt_sync_dl1_armed' not in d:
        return 'afe_mmio_not_read'
    bits = ('afe_on', 'afe_dl1_on', 'afe_bt_sync_dl1_armed', 'afe_bt_sync_dl1_triggered')
    if any(d.get(k) not in (0, 1) for k in bits):
        return 'dl1_incomplete'
    base, end, first, last = (_number(d.get('afe_dl1_' + key))
                              for key in ('base', 'end', 'cur_1', 'cur_2'))
    if None in (base, end, first, last):
        return 'dl1_incomplete'
    if not (0 < base < end <= 0xffffffff and base <= first <= end and base <= last <= end):
        return 'dl1_invalid_ring'
    moving = first != last
    if d.get('afe_dl1_cur_advancing') is not moving:
        return 'dl1_inconsistent'
    if (d.get('ull_active'), d.get('ull_stream'), d.get('ull_channel')) != (1, 3, 7):
        return 'dl1_stream_transition'
    if not d['afe_on']:
        return 'dl1_inconsistent' if moving else 'afe_off'
    if d['afe_dl1_on'] or (d['afe_bt_sync_dl1_armed'] and d['afe_bt_sync_dl1_triggered']):
        return 'dl1_running' if moving else 'dl1_stationary_sample'
    if moving or d['afe_bt_sync_dl1_triggered']:
        return 'dl1_inconsistent'
    if d['afe_bt_sync_dl1_armed']:
        return 'dl1_sync_wait_sample'
    return 'dl1_off_no_bt_sync'


def classify_tx(d):
    """Flag the exact modeled combination only. Stopping is a normal transient."""
    flags = _number(d.get('app_flags'))
    cb = _number(d.get('usb_forward_callback'))
    active, requested, handle = (d.get(k) for k in ('app_active', 'app_requested', 'app_handle'))
    if (flags is None or cb is None or active not in (0, 1) or requested not in (0, 1)
            or handle not in range(-1, 16) or _number(d.get('app_flags_end')) is None):
        return 'tx_incomplete'
    if flags != _number(d['app_flags_end']) or requested != d.get('app_requested_end', requested):
        return 'tx_transition'
    if flags == 0x22:
        return 'tx_stopping'
    if (active, requested, flags, handle, cb) == (0, 1, 4, -1, 0):
        return 'tx_restart_pending_sample'
    if (active, requested, flags, handle, cb) == (0, 0, 0, -1, 0):
        return 'tx_idle'
    if (active, requested, flags) == (1, 1, 0) and handle >= 0 and cb:
        return 'tx_callback_present'
    return 'tx_indeterminate'


def summarize(snapshots, target):
    """Require agreement throughout this completed run before reporting suspicion."""
    classify = {'tx': classify_tx, 'rx_master': classify_snapshot}[target]
    rows = [s['decoded'] for s in snapshots]
    labels = [classify(d) for d in rows]
    if not rows:
        return 'no_samples'
    if len(set(labels)) != 1:
        return 'mixed_observations'
    label = labels[0]
    if label == 'tx_restart_pending_sample':
        if len(rows) < 2 or any(d.get('app_requested_end') != 1 for d in rows):
            return 'tx_restart_unconfirmed'
        return 'tx_restart_stall_suspected'
    if label not in ('dl1_sync_wait_sample', 'dl1_stationary_sample'):
        return label
    if len(rows) < 2:
        return 'dl1_stationary_unconfirmed'
    # A new link, a changed configuration, or any movement between pairs
    # invalidates the stationary inference. A pointer can advance and wrap.
    keys = ('ull_link_handle', 'radio_link_handle', 'radio_air_cis_handle',
            'radio_lower_state', 'afe_dl1_base', 'afe_dl1_end', 'afe_dl1_cur_1',
            'afe_bt_sync_dl1_armed', 'afe_bt_sync_dl1_triggered', 'afe_dl1_on')
    if any(d.get(k) is None or d[k] != rows[0][k] for d in rows for k in keys):
        return 'mixed_observations'
    if rows[0]['ull_link_handle'] != rows[0]['radio_link_handle'] or rows[0]['radio_lower_state'] != 5:
        return 'dl1_stream_transition'
    return ('dl1_sync_wait_suspected' if label == 'dl1_sync_wait_sample'
            else 'dl1_stationary_suspected')
