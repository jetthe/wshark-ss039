-- ERTMS/ETCS NRBC (Neighbour RBC) message dissector for Wireshark.
--
-- Implements the NRBC message formats of ERA SUBSET-039 v3.2.0 "FIS for the
-- RBC/RBC Handover" (chapter 5, current system version language). Packet
-- header layouts and variable codings come from SUBSET-026 v3.6.0 chapter 7.
--
-- All multi-bit values are packed MSB first, without any alignment between
-- fields. Packets are bit-contiguous; only the end of the message is padded
-- with zero bits up to the next octet border. L_MESSAGE (bytes) and L_PACKET
-- (bits, including the packet header) let the dissector validate each message.
--
-- How it works: dissection happens in two phases.
--   1. parse() walks the bit stream and records every field as an "event".
--      A message is only accepted if everything matches the specification
--      (known message id, L_MESSAGE equals the payload length, all mandatory
--      fields and packets present, allowed packets only, no duplicates except
--      65/66/88, and the content ends exactly at the padded message length).
--      This strict validation is what makes the TCP/UDP heuristics safe.
--   2. render_events() turns the accepted events into a Wireshark tree.
--      Bit fields are shown with their exact bit range and with the byte
--      range they overlap, because Wireshark tree items are byte based.
--
-- Scope: only the current message language is decoded. The older system
-- version formats (SUBSET-039 chapter 6 and annexes) and the SUBSET-098
-- safe communication wrapper are not decoded; use the "offset" preference
-- to skip wrapper bytes in front of the NRBC message.

local nrbc = Proto("nrbc", "ERTMS/ETCS NRBC Message (SUBSET-039 v3.2.0)")

-- NRBC message identifiers (NID_NRBCMESSAGE), SUBSET-039 v3.2.0 table 14.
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

-- Onboard operating modes (M_MODE), SUBSET-026 v3.6.0 chapter 7.
-- Note: since Baseline 3, value 12 is Limited Supervision (LS).
local MODE_NAMES = {
  [0] = "Full Supervision", [1] = "On Sight", [2] = "Staff Responsible",
  [3] = "Shunting", [4] = "Unfitted", [5] = "Sleeping", [6] = "Stand By",
  [7] = "Trip", [8] = "Post Trip", [9] = "System Failure", [10] = "Isolation",
  [11] = "Non Leading", [12] = "Limited Supervision", [13] = "National System",
  [14] = "Reversing", [15] = "Passive Shunting",
}

-- Q_RRICONFSTATUS: result of an RRI Confirmation, SUBSET-039 section 5.6.
local RRI_CONFIRM_NAMES = {
  [0] = "No response from train", [1] = "Not confirmed (negative)",
  [2] = "Confirmed (positive)", [3] = "Spare",
}

-- Q_RRIMACHANGE: relation of the MA to the previous acknowledged RRI.
local MA_CHANGE_NAMES = {
  [0] = "Unchanged", [1] = "Created", [2] = "Extended", [3] = "Shortened",
}

-- Q_DIR: validity direction of a track-to-train packet (2 bits).
local Q_DIR_NAMES = {
  [0] = "Reverse", [1] = "Nominal", [2] = "Both directions", [3] = "Spare",
}

-- Q_SCALE: distance scale used inside a packet (2 bits).
local Q_SCALE_NAMES = {
  [0] = "10 cm scale", [1] = "1 m scale", [2] = "10 m scale", [3] = "Spare",
}

-- Packet layouts, track to train (SUBSET-026 v3.6.0, 7.4.2).
-- Every track-to-train packet starts with NID_PACKET (8), Q_DIR (2),
-- L_PACKET (13) and, when it carries distance information, Q_SCALE (2).
-- Packet 66 (TSR revocation) has no distances and therefore no Q_SCALE.
-- "dir"/"scale" tell the parser which header fields to expect.
local PACKETS_TRACK2TRAIN = {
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

-- Packet layouts, train to track (SUBSET-026 v3.6.0, 7.4.3).
-- Train-to-track packets start with NID_PACKET (8) and L_PACKET (13) only:
-- no Q_DIR and no Q_SCALE. Packet numbers can have a different meaning per
-- direction (packet 5 is "Linking" track-to-train but "Train running
-- number" train-to-track), which is why two separate tables are kept.
local PACKETS_TRAIN2TRACK = {
  [2] = { name = "Onboard supported system versions", dir = false, scale = false },
  [5] = { name = "Train running number", dir = false, scale = false },
  [11] = { name = "Train data", dir = false, scale = false },
}

-- Filterable fields. Bit-length fields use the smallest suitable integer
-- type; the actual values are extracted by the bit reader below.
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
-- NID_PACKET intentionally has no value string: packet numbers are
-- direction dependent, so the packet name is shown in the group label instead.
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

-- User preferences, visible in Wireshark under Protocols -> NRBC.
nrbc.prefs.offset = Pref.uint("Payload offset (bytes)", 0,
  "Bytes to skip at the start of the transport payload, e.g. a Subset-098 safe communication header")
nrbc.prefs.show_bit_offsets = Pref.bool("Show bit ranges", true,
  "Append the bit range of each field (counted from the start of the NRBC message) to its label")

-- Header sizes in bits (SUBSET-039 v3.2.0 figure 5 and section 5.4.3).
-- All messages except Life Sign share the 123-bit header (fields 1-9).
-- Life Sign has its own short header: id, length, NID_C, NID_RBC, T_RBC.
local STANDARD_HEADER_BITS = 123
local LIFE_SIGN_HEADER_BITS = 74

-- Read n bits starting at absolute bit position pos, MSB first, and return
-- them as an unsigned number. Pure arithmetic is used instead of the bit
-- library so that 32-bit values (timestamps) stay correct on every Lua
-- version and every Wireshark release.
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

-- Cursor: tracks the current bit position while parsing and collects the
-- resulting events. end_pos is the end of the NRBC message in bits, so no
-- field or packet can read beyond the message declared by L_MESSAGE.
local Cursor = {}
Cursor.__index = Cursor

function Cursor.new(tvb, start_bit, end_bit)
  return setmetatable({ tvb = tvb, pos = start_bit, end_pos = end_bit, events = {} }, Cursor)
end

-- Read one field of n bits, record it as an event and advance the cursor.
-- Returns nil when the field does not fit anymore (truncated message).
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

-- Record a plain text note (padding, end-of-information flag).
function Cursor:text(pos, nbits, text)
  table.insert(self.events, { kind = "text", pos = pos, nbits = nbits, text = text })
end

-- Read nbits of packet content and store them as a hex string. Content is
-- often not octet aligned, so bits are repacked MSB first and the last byte
-- is zero padded; the exact bit count is kept in the suffix.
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

-- T_RBC/T_RBCACK/T_RBCCONF count 10 ms ticks; show the value in seconds too.
local function seconds_suffix(v)
  return string.format(" = %.2f s", v / 100)
end

-- Standard 123-bit NRBC header, fields 1-9 of SUBSET-039 figure 5.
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

-- Short Life Sign header (SUBSET-039 section 5.4.3): no engine identity, no
-- border balise group and no M_ACK.
local function parse_life_sign_header(c)
  return c:field(hf.message_id, 8)
    and c:field(hf.length, 10)
    and c:field(hf.nid_c_rbc, 10)
    and c:field(hf.nid_rbc, 14)
    and c:field(hf.t_rbc, 32, seconds_suffix)
end

-- Variable part of the RRI Request (message 202, SUBSET-039 section 5.2.2).
-- Order and bit lengths follow the specification table exactly; the three
-- new Baseline 3 counters (LX, platform, PBD) sit between N_REMAINMODEPROFILE
-- and the Q_REMAIN... flags.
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

-- Pre-Announcement (201, section 5.2.1). M_MODE decides the remaining
-- content: NL (11) carries Q_MASTERENGINE and optionally the leading
-- engine identity; FS/OS/SR/TR/PT/LS (0,1,2,7,8,12) require packet 11.
-- Packets 2 and 5 are optional in every supported mode. All packets in this
-- message are train-to-track, because the data originates on board.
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

-- Route Related Information (221, section 5.3.1). Q_TDCHANGE is only present
-- when the MA is unchanged. Mandatory packets are 15, 21 and 27; the optional
-- list follows section 5.3.1.1. All packets are track-to-train.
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

-- Train Data (207, section 5.2.5): standard header plus packet 11.
local function body_train_data(c, ctx)
  ctx.allowed_packets = { [11] = true }
  ctx.required_packets = { [11] = true }
  return true
end

-- Train Running Number (208, section 5.2.6): standard header plus the
-- train-to-track packet 5 (Train running number).
local function body_train_running_number(c, ctx)
  ctx.allowed_packets = { [5] = true }
  ctx.required_packets = { [5] = true }
  return true
end

-- Request for RRI Confirmation (224, section 5.3.3): packet 15 mandatory,
-- packet 80 the only allowed optional packet. Track-to-train packets.
local function body_request_rri_confirmation(c, ctx)
  ctx.allowed_packets = { [15] = true, [80] = true }
  ctx.required_packets = { [15] = true }
  return true
end

-- Acknowledgement (205): header plus the timestamp of the message being
-- acknowledged. Cancellation (204), Announcement (203), Taking Over
-- Responsibility (222) and Life Sign (223) have header-only bodies.
local function body_ack(c)
  return c:field(hf.t_rbcack, 32, seconds_suffix) ~= nil
end

-- RRI Confirmation (206, section 5.2.4): timestamp of the confirmed message
-- plus the confirmation status.
local function body_rri_confirmation(c)
  return c:field(hf.t_rbccconf, 32, seconds_suffix) ~= nil
    and c:field(hf.q_rriconfstatus, 2) ~= nil
end

local function no_body(_c, _ctx)
  return true
end

-- Message registry. "body" parses the message specific variables and fills
-- ctx.allowed_packets/ctx.required_packets. "packets" selects the packet
-- layout table: "track2train" or "train2track". Life Sign uses its own
-- header and carries no packets.
local MESSAGES = {
  [201] = { name = MSG_NAMES[201], direction = "RBCHOV -> RBCACC", body = body_preannouncement, packets = "train2track" },
  [202] = { name = MSG_NAMES[202], direction = "RBCHOV -> RBCACC", body = body_rri_request },
  [203] = { name = MSG_NAMES[203], direction = "RBCHOV -> RBCACC", body = no_body },
  [204] = { name = MSG_NAMES[204], direction = "both", body = no_body },
  [205] = { name = MSG_NAMES[205], direction = "both", body = body_ack },
  [206] = { name = MSG_NAMES[206], direction = "RBCHOV -> RBCACC", body = body_rri_confirmation },
  [207] = { name = MSG_NAMES[207], direction = "RBCHOV -> RBCACC", body = body_train_data, packets = "train2track" },
  [208] = { name = MSG_NAMES[208], direction = "RBCHOV -> RBCACC", body = body_train_running_number, packets = "train2track" },
  [221] = { name = MSG_NAMES[221], direction = "RBCACC -> RBCHOV", body = body_rri, packets = "track2train" },
  [222] = { name = MSG_NAMES[222], direction = "RBCACC -> RBCHOV", body = no_body },
  [223] = { name = MSG_NAMES[223], direction = "both", body = no_body, life_sign = true },
  [224] = { name = MSG_NAMES[224], direction = "RBCACC -> RBCHOV", body = body_request_rri_confirmation, packets = "track2train" },
}

-- Parse one packet starting at the cursor. The packet layout table is
-- chosen from the message context, because packet numbers are direction
-- dependent. L_PACKET gives the total packet size in bits, header included,
-- so the cursor can jump exactly to the next packet. Only SUBSET-039 listed
-- packets are accepted; anything else makes the message inconsistent.
local function parse_packet(c, ctx)
  local packet_start = c.pos
  local packet_id = read_bits(c.tvb, packet_start, 8)
  local packet_table = ctx.packet_context == "train2track" and PACKETS_TRAIN2TRACK or PACKETS_TRACK2TRAIN
  local p = packet_table[packet_id]
  if p == nil then
    return false
  end
  if ctx.allowed_packets and not ctx.allowed_packets[packet_id] then
    return false
  end
  -- SUBSET-039 section 5.1.1.7: duplicate packet types are forbidden except
  -- for TSR (65), TSR revocation (66) and level crossing information (88).
  if ctx.seen_packets[packet_id] and packet_id ~= 65 and packet_id ~= 66 and packet_id ~= 88 then
    return false
  end
  ctx.seen_packets[packet_id] = true

  -- Packet fields go into a child event list so they can be rendered as a
  -- subtree titled with the packet number and name.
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

-- Parse packets until fewer than 8 bits remain (those are padding), or until
-- the end-of-information flag (packet 255, eight bits set) is found. Afterwards
-- all mandatory packets of the message must have been seen.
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

-- Main entry point used by both heuristics. Returns a cursor with the
-- recorded events when the payload is a valid NRBC message, nil otherwise.
-- Validation invariant: the parsed content, padded to whole bytes, must be
-- exactly L_MESSAGE bytes long and L_MESSAGE must equal the payload size.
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

-- Render parsed events into the Wireshark tree. Tree items cover whole
-- bytes, so each field highlights the bytes it overlaps and carries its
-- exact value plus (optionally) its bit range relative to the message start.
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

-- Heuristic dissector for TCP and UDP payloads. Returning false lets other
-- dissectors handle the packet; returning true keeps the NRBC dissection.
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
