"""Generate the Lua packet layout, field-bit and enum tables for subset039_nrbc.lua.

Reads tests/packet_layouts.py (the shared NRBC packet layouts) and tests/enums.json
(value names extracted from SUBSET-026 v3.6.0 chapter 7) and writes the Lua data
block to stdout. Replace the generated block in subset039_nrbc.lua with this output
when the layouts or enums change:

    python3 tests/generate_lua_layouts.py > /tmp/nrbc_data.lua
"""
import re, json, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from packet_layouts import LAYOUTS

data = json.load(open(HERE / 'enums.json'))
enums = data['enums']

# ---- clean enum names ----
def clean_name(name):
    name = name.replace('\uf0a5', 'No restriction given')
    # remove trailing spare/range annotations
    name = re.sub(r'\s+[–-]?\s*\d+\s*-\s*\d+\s+Spare.*$', '', name)
    name = re.sub(r'\s+[–-]?\s*[01]+\s+Spare.*$', '', name)
    name = re.sub(r'\s+\d+-\d+\s+Spare.*$', '', name)
    name = re.sub(r'\s*\.\s*\.\s*\.\s*.*$', '', name)
    return name.strip(' –-')

for name, entries in list(enums.items()):
    cleaned = []
    for value, n in entries:
        n = clean_name(n)
        if not n or n.lower() == 'spare':
            continue
        cleaned.append([value, n])
    if cleaned:
        enums[name] = cleaned
    else:
        del enums[name]

# variables whose parsed enum is not reliable -> numeric display only
for name in ['M_VERSION', 'L_NVKRINT', 'V_MAXTRAIN']:
    enums.pop(name, None)

# ---- collect field bits from layouts ----
field_bits = {}
def walk(nodes):
    for node in nodes:
        if node['kind'] == 'field':
            name, bits = node['name'], node['bits']
            if name in field_bits and field_bits[name] != bits:
                raise SystemExit(f'bit length mismatch for {name}: {field_bits[name]} vs {bits}')
            field_bits[name] = bits
        elif node['kind'] == 'if':
            walk(node['then']); walk(node['else'])
        elif node['kind'] == 'iter':
            field_bits['N_ITER'] = 5
            walk(node['body'])
for layout in LAYOUTS.values():
    walk(layout)

# ---- serialize conditions and nodes to Lua ----
def lua_cond(c):
    op = c[0]
    if op in ('eq', 'ne'):
        return f'{{op="{op}", var="{c[1]}", value={c[2]}}}'
    if op == 'in':
        vals = ','.join(str(v) for v in c[2])
        return f'{{op="in", var="{c[1]}", values={{{vals}}}}}'
    if op in ('and', 'or'):
        conds = ','.join(lua_cond(x) for x in c[1])
        return f'{{op="{op}", conds={{{conds}}}}}'
    raise ValueError(c)

def lua_nodes(nodes, indent):
    pad = '  ' * indent
    parts = []
    for node in nodes:
        kind = node['kind']
        if kind == 'field':
            s = f'{{kind="field", name="{node["name"]}", bits={node["bits"]}'
            if node['cond']:
                s += f', cond={lua_cond(node["cond"])}'
            s += '}'
        elif kind == 'if':
            then = lua_nodes(node['then'], indent+1)
            otherwise = lua_nodes(node['else'], indent+1)
            s = (f'{{kind="if", var="{node["var"]}", eq={node["eq"]}, '
                 f'then_body={then}, else_body={otherwise}}}')
        elif kind == 'iter':
            body = lua_nodes(node['body'], indent+1)
            s = f'{{kind="iter", label="{node["label"]}", body={body}}}'
        else:
            raise ValueError(kind)
        parts.append(pad + s)
    return '{\n' + ',\n'.join(parts) + '\n' + ('  ' * (indent-1) if indent > 0 else '') + '}'

out = []
out.append('-- Auto-generated from tests/packet_layouts.py and SUBSET-026 v3.6.0 chapter 7.')
out.append('-- Do not edit manually; regenerate with tests/generate_lua_layouts.py.')
out.append('')
out.append('local FIELD_BITS = {')
for name in sorted(field_bits):
    out.append(f'  {name} = {field_bits[name]},')
out.append('}')
out.append('')
out.append('local ENUMS = {')
for name in sorted(enums):
    if name not in field_bits:
        continue
    values = sorted(v for v, _ in enums[name])
    if values != list(range(len(values))):
        # Only complete contiguous enumerations (0..n-1) are attached as value
        # strings; special-only value lists would show 'Unknown' for normal values.
        continue
    entries = ','.join(f' [{v}]="{n}"' for v, n in enums[name])
    out.append(f'  {name} = {{{entries} }},')
out.append('}')
out.append('')
out.append('local PACKET_LAYOUTS = {')
for (pid, context), layout in sorted(LAYOUTS.items()):
    out.append(f'  ["{pid}|{context}"] = {lua_nodes(layout, 1)},')
out.append('}')
out.append('')

print('\n'.join(out))
