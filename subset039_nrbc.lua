local nrbc = Proto("nrbc", "ERTMS/ETCS NRBC Message (SUBSET-039 v3.2.0)")

local MSG_NAMES = {
  [201] = "Pre-Announcement",
  [202] = "Route Related Information Request",
  [203] = "Announcement",
  [204] = "Cancellation",
  [205] = "Acknowledgement",
  [206] = "RRI Confirmation",
  [207] = "Train Data",
  [208] = "Train Running Number",
  [221] = "Route Related Information",
  [222] = "Taking Over Responsibility",
  [223] = "Life Sign",
  [224] = "Request for RRI Confirmation",
}

local MODE_NAMES = {
  [0] = "Full Supervision", [1] = "On Sight", [2] = "Staff Responsible",
  [3] = "Shunting", [4] = "Unfitted", [5] = "Sleeping", [6] = "Stand By",
  [7] = "Trip", [8] = "Post Trip", [9] = "System Failure", [10] = "Isolation",
  [11] = "Non Leading", [12] = "Limited Supervision", [13] = "National System",
  [14] = "Reversing", [15] = "Passive Shunting",
}

local RRI_CONFIRM_NAMES = {
  [0] = "No response from train", [1] = "Not confirmed (negative)",
  [2] = "Confirmed (positive)", [3] = "Spare",
}

local MA_CHANGE_NAMES = {
  [0] = "Unchanged", [1] = "Created", [2] = "Extended", [3] = "Shortened",
}

local Q_DIR_NAMES = {
  [0] = "Reverse", [1] = "Nominal", [2] = "Both directions", [3] = "Spare",
}

local Q_SCALE_NAMES = {
  [0] = "10 cm scale", [1] = "1 m scale", [2] = "10 m scale", [3] = "Spare",
}

local PACKETS_T2T = {
  [3] = { name = "National Values", dir = true, scale = true },
  [5] = { name = "Linking", dir = true, scale = true },
  [15] = { name = "Level 2/3 Movement Authority", dir = true, scale = true },
  [21] = { name = "Gradient Profile", dir = true, scale = true },
  [27] = { name = "International Static Speed Profile", dir = true, scale = true },
  [39] = { name = "Track Condition Change of traction system", dir = true, scale = true },
  [40] = { name = "Track Condition Change of allowed current consumption", dir = true, scale = true },
  [41] = { name = "Level Transition Order", dir = true, scale = true },
  [51] = { name = "Axle Load Speed Profile", dir = true, scale = true },
  [52] = { name = "Permitted Braking Distance Information", dir = true, scale = true },
  [65] = { name = "Temporary Speed Restriction", dir = true, scale = true },
  [66] = { name = "Temporary Speed Restriction Revocation", dir = true, scale = false },
  [68] = { name = "Track Condition", dir = true, scale = true },
  [69] = { name = "Track Condition Station Platforms", dir = true, scale = true },
  [70] = { name = "Route Suitability Data", dir = true, scale = true },
  [71] = { name = "Adhesion factor", dir = true, scale = true },
  [80] = { name = "Mode profile", dir = true, scale = true },
  [88] = { name = "Level Crossing information", dir = true, scale = true },
}

local PACKETS_TTT = {
  [2] = { name = "Onboard supported system versions", dir = false, scale = false },
  [5] = { name = "Train running number", dir = false, scale = false },
  [11] = { name = "Train data", dir = false, scale = false },
}

local hf = {}
hf.message_id = ProtoField.uint8("nrbc.message_id", "NID_NRBCMESSAGE", base.DEC, MSG_NAMES)
hf.length = ProtoField.uint16("nrbc.length", "L_MESSAGE (bytes)")
hf.nid_c_rbc = ProtoField.uint16("nrbc.nid_c_rbc", "NID_C (sending RBC)")
hf.nid_rbc = ProtoField.uint16("nrbc.nid_rbc", "NID_RBC (sending RBC)")
hf.nid_engine = ProtoField.uint24("nrbc.nid_engine", "NID_ENGINE (handed over engine)")
hf.nid_c_bg = ProtoField.uint16("nrbc.nid_c_bg", "NID_C (border balise group)")
hf.nid_bg = ProtoField.uint16("nrbc.nid_bg", "NID_BG (border balise group)")
hf.t_rbc = ProtoField.uint32("nrbc.t_rbc", "T_RBC (timestamp of sending RBC)")
hf.m_ack = ProtoField.bool("nrbc.m_ack", "M_ACK (acknowledgement requested)")
hf.m_mode = ProtoField.uint8("nrbc.m_mode", "M_MODE (onboard operating mode)", base.DEC, MODE_NAMES)
hf.q_masterengine = ProtoField.bool("nrbc.q_masterengine", "Q_MASTERENGINE")
hf.nid_engine_leading = ProtoField.uint24("nrbc.nid_engine_leading", "NID_ENGINE (leading engine)")
hf.d_remaindistance = ProtoField.uint16("nrbc.d_remaindistance", "D_REMAINDISTANCE")
hf.n_remaineoaintervals = ProtoField.uint8("nrbc.n_remaineoaintervals", "N_REMAINEOAINTERVALS")
hf.n_remaintsr = ProtoField.uint8("nrbc.n_remaintsr", "N_REMAINTSR")
hf.q_addrestrictions = ProtoField.bool("nrbc.q_addrestrictions", "Q_ADDRESTRICTIONS")
hf.n_remainlinkedbg = ProtoField.uint8("nrbc.n_remainlinkedbg", "N_REMAINLINKEDBG")
hf.n_remaingradientchanges = ProtoField.uint8("nrbc.n_remaingradientchanges", "N_REMAINGRADIENTCHANGES")
hf.n_remainmasegment = ProtoField.uint8("nrbc.n_remainmasegment", "N_REMAINMASECTION")
hf.n_remainspeedchange = ProtoField.uint8("nrbc.n_remainspeedchange", "N_REMAINSPEEDCHANGE")
hf.n_remaintrackcond = ProtoField.uint8("nrbc.n_remaintrackcond", "N_REMAINTRACKCOND")
hf.n_remainasp = ProtoField.uint8("nrbc.n_remainasp", "N_REMAINASP")
hf.n_remainmodeprofile = ProtoField.uint8("nrbc.n_remainmodeprofile", "N_REMAINMODEPROFILE")
hf.n_remainlx = ProtoField.uint8("nrbc.n_remainlx", "N_REMAINLX")
hf.n_remainplatform = ProtoField.uint8("nrbc.n_remainplatform", "N_REMAINPLATFORM")
hf.n_remainpbd = ProtoField.uint8("nrbc.n_remainpbd", "N_REMAINPBD")
hf.q_remain_axleload = ProtoField.bool("nrbc.q_remain_axleload", "Q_REMAINAXLELOAD")
hf.q_remain_loadinggauge = ProtoField.bool("nrbc.q_remain_loadinggauge", "Q_REMAINLOADINGGAUGE")
hf.q_remain_traction = ProtoField.bool("nrbc.q_remain_traction", "Q_REMAINTRACTION")
hf.q_remain_leveltransition = ProtoField.bool("nrbc.q_remain_leveltransition", "Q_REMAINLEVELTRANSITION")
hf.q_remain_tractionsystemchange = ProtoField.bool("nrbc.q_remain_tractionsystemchange", "Q_REMAINTRACTIONSYSTEMCHANGE")
hf.q_remain_current = ProtoField.bool("nrbc.q_remain_current", "Q_REMAINCURRENT")
hf.t_rbcack = ProtoField.uint32("nrbc.t_rbcack", "T_RBCACK (timestamp being acknowledged)")
hf.t_rbccconf = ProtoField.uint32("nrbc.t_rbccconf", "T_RBCCONF (timestamp being confirmed)")
hf.q_rriconfstatus = ProtoField.uint8("nrbc.q_rriconfstatus", "Q_RRICONFSTATUS", base.DEC, RRI_CONFIRM_NAMES)
hf.q_rrimachange = ProtoField.uint8("nrbc.q_rrimachange", "Q_RRIMACHANGE", base.DEC, MA_CHANGE_NAMES)
hf.q_tdchange = ProtoField.bool("nrbc.q_tdchange", "Q_TDCHANGE")
hf.q_matimer = ProtoField.bool("nrbc.q_matimer", "Q_MATIMER")
hf.packet_id = ProtoField.uint8("nrbc.packet.id", "NID_PACKET", base.DEC)
hf.packet_dir = ProtoField.uint8("nrbc.packet.direction", "Q_DIR", base.DEC, Q_DIR_NAMES)
hf.packet_length = ProtoField.uint16("nrbc.packet.length", "L_PACKET (bits)")
hf.packet_scale = ProtoField.uint8("nrbc.packet.scale", "Q_SCALE", base.DEC, Q_SCALE_NAMES)
hf.packet_content = ProtoField.string("nrbc.packet.content", "Packet content (hex)")

nrbc.fields = {
  hf.message_id, hf.length, hf.nid_c_rbc, hf.nid_rbc, hf.nid_engine, hf.nid_c_bg,
  hf.nid_bg, hf.t_rbc, hf.m_ack, hf.m_mode, hf.q_masterengine, hf.nid_engine_leading,
  hf.d_remaindistance, hf.n_remaineoaintervals, hf.n_remaintsr, hf.q_addrestrictions,
  hf.n_remainlinkedbg, hf.n_remaingradientchanges, hf.n_remainmasegment,
  hf.n_remainspeedchange, hf.n_remaintrackcond, hf.n_remainasp, hf.n_remainmodeprofile,
  hf.n_remainlx, hf.n_remainplatform, hf.n_remainpbd,
  hf.q_remain_axleload, hf.q_remain_loadinggauge, hf.q_remain_traction,
  hf.q_remain_leveltransition, hf.q_remain_tractionsystemchange, hf.q_remain_current,
  hf.t_rbcack, hf.t_rbccconf, hf.q_rriconfstatus, hf.q_rrimachange, hf.q_tdchange,
  hf.q_matimer, hf.packet_id, hf.packet_dir, hf.packet_length, hf.packet_scale,
  hf.packet_content,
}

nrbc.prefs.offset = Pref.uint("Payload offset (bytes)", 0,
  "Bytes to skip at the start of the transport payload, e.g. a Subset-098 safe communication header")
nrbc.prefs.show_bit_offsets = Pref.bool("Show bit ranges", true,
  "Append the bit range of each field (counted from the start of the NRBC message) to its label")

local STANDARD_HEADER_BITS = 123
local LIFE_SIGN_HEADER_BITS = 74

local function read_bits(tvb, pos, n)
  local v = 0
  local remaining = n
  while remaining > 0 do
    local byte_index = math.floor(pos / 8)
    local inner = pos % 8
    local take = math.min(remaining, 8 - inner)
    local b = tvb(byte_index, 1):uint()
    local shift = 8 - inner - take
    local part = math.floor(b / 2 ^ shift) % 2 ^ take
    v = v * 2 ^ take + part
    pos = pos + take
    remaining = remaining - take
  end
  return v
end

local Cursor = {}
Cursor.__index = Cursor

function Cursor.new(tvb, start_bit, end_bit)
  return setmetatable({ tvb = tvb, pos = start_bit, end_pos = end_bit, events = {} }, Cursor)
end

function Cursor:field(field, n, suffix)
  if self.pos + n > self.end_pos then
    return nil
  end
  local pos = self.pos
  local v = read_bits(self.tvb, pos, n)
  self.pos = pos + n
  local suffix_text = suffix
  if type(suffix) == "function" then
    suffix_text = suffix(v)
  end
  table.insert(self.events, { kind = "field", hf = field, pos = pos, nbits = n, value = v, suffix = suffix_text })
  return v
end

function Cursor:text(pos, nbits, text)
  table.insert(self.events, { kind = "text", pos = pos, nbits = nbits, text = text })
end

function Cursor:hex_field(field, pos, nbits)
  local nbytes = math.ceil(nbits / 8)
  local parts = {}
  local remaining = nbits
  local p = pos
  for i = 1, nbytes do
    local take = math.min(remaining, 8)
    local v = read_bits(self.tvb, p, take)
    if take < 8 then
      v = v * 2 ^ (8 - take)
    end
    parts[i] = string.format("%02X", v)
    p = p + take
    remaining = remaining - take
  end
  table.insert(self.events, {
    kind = "field", hf = field, pos = pos, nbits = nbits,
    value = table.concat(parts, " "), suffix = string.format(" (%d bits)", nbits),
  })
  self.pos = pos + nbits
end

local function seconds_suffix(v)
  return string.format(" = %.2f s", v / 100)
end

local function parse_standard_header(c)
  return c:field(hf.message_id, 8)
    and c:field(hf.length, 10)
    and c:field(hf.nid_c_rbc, 10)
    and c:field(hf.nid_rbc, 14)
    and c:field(hf.nid_engine, 24)
    and c:field(hf.nid_c_bg, 10)
    and c:field(hf.nid_bg, 14)
    and c:field(hf.t_rbc, 32, seconds_suffix)
    and c:field(hf.m_ack, 1)
end

local function parse_life_sign_header(c)
  return c:field(hf.message_id, 8)
    and c:field(hf.length, 10)
    and c:field(hf.nid_c_rbc, 10)
    and c:field(hf.nid_rbc, 14)
    and c:field(hf.t_rbc, 32, seconds_suffix)
end

local RRI_REQUEST_FIELDS = {
  { hf.d_remaindistance, 15, " m" },
  { hf.n_remaineoaintervals, 5 },
  { hf.n_remaintsr, 5 },
  { hf.q_addrestrictions, 1 },
  { hf.n_remainlinkedbg, 5 },
  { hf.n_remaingradientchanges, 5 },
  { hf.n_remainmasegment, 5 },
  { hf.n_remainspeedchange, 5 },
  { hf.n_remaintrackcond, 5 },
  { hf.n_remainasp, 6 },
  { hf.n_remainmodeprofile, 5 },
  { hf.n_remainlx, 5 },
  { hf.n_remainplatform, 5 },
  { hf.n_remainpbd, 5 },
  { hf.q_remain_axleload, 1 },
  { hf.q_remain_loadinggauge, 1 },
  { hf.q_remain_traction, 1 },
  { hf.q_remain_leveltransition, 1 },
  { hf.q_remain_tractionsystemchange, 1 },
  { hf.q_remain_current, 1 },
}

local function body_rri_request(c)
  for _, f in ipairs(RRI_REQUEST_FIELDS) do
    if c:field(f[1], f[2], f[3]) == nil then
      return false
    end
  end
  return true
end

local function body_preannouncement(c, ctx)
  local mode = c:field(hf.m_mode, 4)
  if mode == nil then
    return false
  end
  ctx.allowed_packets = { [2] = true, [5] = true, [11] = true }
  if mode == 11 then
    local q = c:field(hf.q_masterengine, 1)
    if q == nil then
      return false
    end
    if q == 1 and c:field(hf.nid_engine_leading, 24) == nil then
      return false
    end
    ctx.required_packets = {}
  elseif mode == 0 or mode == 1 or mode == 2 or mode == 7 or mode == 8 or mode == 12 then
    ctx.required_packets = { [11] = true }
  else
    return false
  end
  return true
end

local function body_rri(c, ctx)
  local ma_change = c:field(hf.q_rrimachange, 2)
  if ma_change == nil then
    return false
  end
  if ma_change == 0 and c:field(hf.q_tdchange, 1) == nil then
    return false
  end
  if c:field(hf.q_matimer, 1) == nil then
    return false
  end
  ctx.allowed_packets = { [3] = true, [5] = true, [15] = true, [21] = true, [27] = true,
    [39] = true, [40] = true, [41] = true, [51] = true, [52] = true, [65] = true,
    [66] = true, [68] = true, [69] = true, [70] = true, [71] = true, [80] = true,
    [88] = true }
  ctx.required_packets = { [15] = true, [21] = true, [27] = true }
  return true
end

local function body_train_data(c, ctx)
  ctx.allowed_packets = { [11] = true }
  ctx.required_packets = { [11] = true }
  return true
end

local function body_train_running_number(c, ctx)
  ctx.allowed_packets = { [5] = true }
  ctx.required_packets = { [5] = true }
  return true
end

local function body_request_rri_confirmation(c, ctx)
  ctx.allowed_packets = { [15] = true, [80] = true }
  ctx.required_packets = { [15] = true }
  return true
end

local function body_ack(c)
  return c:field(hf.t_rbcack, 32, seconds_suffix) ~= nil
end

local function body_rri_confirmation(c)
  return c:field(hf.t_rbccconf, 32, seconds_suffix) ~= nil
    and c:field(hf.q_rriconfstatus, 2) ~= nil
end

local function no_body(_c, _ctx)
  return true
end

local MESSAGES = {
  [201] = { name = MSG_NAMES[201], direction = "RBCHOV -> RBCACC", body = body_preannouncement, packets = "ttt" },
  [202] = { name = MSG_NAMES[202], direction = "RBCHOV -> RBCACC", body = body_rri_request },
  [203] = { name = MSG_NAMES[203], direction = "RBCHOV -> RBCACC", body = no_body },
  [204] = { name = MSG_NAMES[204], direction = "both", body = no_body },
  [205] = { name = MSG_NAMES[205], direction = "both", body = body_ack },
  [206] = { name = MSG_NAMES[206], direction = "RBCHOV -> RBCACC", body = body_rri_confirmation },
  [207] = { name = MSG_NAMES[207], direction = "RBCHOV -> RBCACC", body = body_train_data, packets = "ttt" },
  [208] = { name = MSG_NAMES[208], direction = "RBCHOV -> RBCACC", body = body_train_running_number, packets = "ttt" },
  [221] = { name = MSG_NAMES[221], direction = "RBCACC -> RBCHOV", body = body_rri, packets = "t2t" },
  [222] = { name = MSG_NAMES[222], direction = "RBCACC -> RBCHOV", body = no_body },
  [223] = { name = MSG_NAMES[223], direction = "both", body = no_body, life_sign = true },
  [224] = { name = MSG_NAMES[224], direction = "RBCACC -> RBCHOV", body = body_request_rri_confirmation, packets = "t2t" },
}

local function parse_packet(c, ctx)
  local packet_start = c.pos
  local packet_id = read_bits(c.tvb, packet_start, 8)
  local packet_table = ctx.packet_context == "ttt" and PACKETS_TTT or PACKETS_T2T
  local p = packet_table[packet_id]
  if p == nil then
    return false
  end
  if ctx.allowed_packets and not ctx.allowed_packets[packet_id] then
    return false
  end
  if ctx.seen_packets[packet_id] and packet_id ~= 65 and packet_id ~= 66 and packet_id ~= 88 then
    return false
  end
  ctx.seen_packets[packet_id] = true

  local child = Cursor.new(c.tvb, c.pos, c.end_pos)
  child.pos = c.pos
  if not child:field(hf.packet_id, 8) then
    return false
  end
  if p.dir and child:field(hf.packet_dir, 2) == nil then
    return false
  end
  local l_packet = child:field(hf.packet_length, 13)
  if l_packet == nil then
    return false
  end
  if p.scale and child:field(hf.packet_scale, 2) == nil then
    return false
  end
  local header_used = child.pos - packet_start
  if l_packet < header_used or packet_start + l_packet > c.end_pos then
    return false
  end
  local content_bits = l_packet - header_used
  local content_start = child.pos
  child:hex_field(hf.packet_content, content_start, content_bits)

  c.pos = packet_start + l_packet
  local label = string.format("Packet %d: %s", packet_id, p.name)
  table.insert(c.events, {
    kind = "group", label = label, pos = packet_start, end_pos = c.pos, children = child.events,
  })
  return true
end

local function parse_packets(c, ctx)
  while c.end_pos - c.pos >= 8 do
    local next_id = read_bits(c.tvb, c.pos, 8)
    if next_id == 255 then
      c:text(c.pos, 8, "Packet 255: End of Information")
      c.pos = c.pos + 8
      break
    end
    if not parse_packet(c, ctx) then
      return false
    end
  end
  for required_id in pairs(ctx.required_packets) do
    if not ctx.seen_packets[required_id] then
      return false
    end
  end
  return true
end

local function parse(tvb)
  local offset = tonumber(nrbc.prefs.offset) or 0
  local start_bit = offset * 8
  local total_bits = tvb:len() * 8
  if start_bit + 18 > total_bits then
    return nil
  end
  local msg_id = read_bits(tvb, start_bit, 8)
  local def = MESSAGES[msg_id]
  if def == nil then
    return nil
  end
  local l_message = read_bits(tvb, start_bit + 8, 10)
  if l_message ~= tvb:len() - offset then
    return nil
  end
  local header_bits = def.life_sign and LIFE_SIGN_HEADER_BITS or STANDARD_HEADER_BITS
  if l_message * 8 < header_bits then
    return nil
  end

  local c = Cursor.new(tvb, start_bit, start_bit + l_message * 8)
  local ctx = { seen_packets = {}, required_packets = {}, allowed_packets = nil, packet_context = def.packets }
  if def.life_sign then
    if not parse_life_sign_header(c) then
      return nil
    end
  elseif not parse_standard_header(c) then
    return nil
  end
  if not def.body(c, ctx) then
    return nil
  end
  if def.packets then
    if not parse_packets(c, ctx) then
      return nil
    end
  end

  local used_bits = c.pos - start_bit
  local padded_bits = math.ceil(used_bits / 8) * 8
  if padded_bits ~= l_message * 8 then
    return nil
  end
  if padded_bits > used_bits then
    c:text(c.pos, padded_bits - used_bits,
      string.format("Padding: %d bit(s)", padded_bits - used_bits))
  end

  c.msg_id = msg_id
  c.def = def
  c.start_bit = start_bit
  c.l_message = l_message
  return c
end

local function render_events(events, tvb, tree, show_bits, start_bit)
  for _, e in ipairs(events) do
    local nbits = e.nbits
    if e.kind == "group" then
      nbits = e.end_pos - e.pos
    end
    local b0 = math.floor(e.pos / 8)
    local b1 = math.max(math.ceil((e.pos + math.max(nbits, 1)) / 8), b0 + 1)
    if e.kind == "field" then
      local item = tree:add(e.hf, tvb(b0, b1 - b0), e.value)
      if e.suffix then
        item:append_text(e.suffix)
      end
      if show_bits then
        item:append_text(string.format(" [bits %d..%d]", e.pos - start_bit, e.pos + e.nbits - 1 - start_bit))
      end
    elseif e.kind == "text" then
      local item = tree:add(e.text, tvb(b0, b1 - b0))
      if show_bits then
        item:append_text(string.format(" [bits %d..%d]", e.pos - start_bit, e.pos + e.nbits - 1 - start_bit))
      end
    elseif e.kind == "group" then
      local sub = tree:add(e.label, tvb(b0, b1 - b0))
      if show_bits then
        sub:append_text(string.format(" [bits %d..%d]", e.pos - start_bit, e.end_pos - 1 - start_bit))
      end
      render_events(e.children, tvb, sub, show_bits, start_bit)
    end
  end
end

local function nrbc_heuristic(tvb, pinfo, tree)
  local c = parse(tvb)
  if c == nil then
    return false
  end
  local offset = c.start_bit / 8
  local top = tree:add(nrbc, tvb(offset, c.l_message))
  top:set_text(string.format("NRBC %s (%d) %s", c.def.name, c.msg_id, c.def.direction))
  render_events(c.events, tvb, top, nrbc.prefs.show_bit_offsets, c.start_bit)
  pinfo.cols.protocol:set("NRBC")
  pinfo.cols.info:set(string.format("%d %s", c.msg_id, c.def.name))
  return true
end

nrbc:register_heuristic("tcp", nrbc_heuristic)
nrbc:register_heuristic("udp", nrbc_heuristic)
