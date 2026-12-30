"""Reference decoder for the NRBC packet content layouts in packet_layouts.py.

Used by gen_samples.py to compute the expected decoded fields of every generated
packet. The layouts are the single source of truth shared with the Lua dissector
(via tests/generate_lua_layouts.py).
"""

from packet_layouts import LAYOUTS


def read_bits(bits, pos, n):
    if pos + n > len(bits):
        raise ValueError(f'not enough bits: need {n} at position {pos}, have {len(bits)}')
    value = 0
    for bit in bits[pos:pos + n]:
        value = (value << 1) | bit
    return value, pos + n


def eval_cond(cond, ctx):
    if cond is None:
        return True
    op = cond[0]
    if op == 'eq':
        return ctx.get(cond[1]) == cond[2]
    if op == 'ne':
        return ctx.get(cond[1]) != cond[2]
    if op == 'in':
        return ctx.get(cond[1]) in cond[2]
    if op == 'and':
        return all(eval_cond(c, ctx) for c in cond[1])
    if op == 'or':
        return any(eval_cond(c, ctx) for c in cond[1])
    raise ValueError(f'unknown condition {cond}')


def decode_nodes(nodes, bits, pos, ctx, fields, path=()):
    for node in nodes:
        kind = node['kind']
        if kind == 'field':
            if not eval_cond(node['cond'], ctx):
                continue
            value, pos = read_bits(bits, pos, node['bits'])
            fields.append({'name': node['name'], 'value': value, 'path': path})
            ctx[node['name']] = value
        elif kind == 'if':
            branch = node['then'] if ctx.get(node['var']) == node['eq'] else node['else']
            pos = decode_nodes(branch, bits, pos, ctx, fields, path)
        elif kind == 'iter':
            count, pos = read_bits(bits, pos, 5)
            fields.append({'name': 'N_ITER', 'value': count, 'path': path,
                           'label': node['label']})
            for i in range(count):
                pos = decode_nodes(node['body'], bits, pos, ctx, fields, path + (i,))
        else:
            raise ValueError(f'unknown node kind {kind}')
    return pos


def decode_packet(pid, context, bits):
    """Decode one packet's content bits into an ordered list of expected fields.

    Raises ValueError if the bits do not match the layout exactly (too short or
    leftover bits), which also validates that the sample builders produce
    complete, spec-conformant packets.
    """
    layout = LAYOUTS[(pid, context)]
    ctx = {}
    fields = []
    pos = decode_nodes(layout, bits, 0, ctx, fields)
    if pos != len(bits):
        raise ValueError(
            f'packet {pid}/{context}: {len(bits) - pos} bits left over '
            f'({pos} of {len(bits)} bits consumed)')
    return fields
