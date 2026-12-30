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
--      Valid messages must match the specification (known message id,
--      L_MESSAGE equals the payload length, all mandatory fields and packets
--      present, allowed packets only, no duplicates except 65/66/88, and the
--      content ends exactly at the padded message length). Recognized messages
--      that fail validation are claimed and marked with an expert error and
--      raw payload instead of being passed to other dissectors.
--   2. render_events() turns the parsed events into a Wireshark tree.
--      Bit fields are shown with their exact bit range and with the byte
--      range they overlap, because Wireshark tree items are byte based.
--
-- Packet contents are decoded variable by variable using PACKET_LAYOUTS, which
-- is generated from tests/packet_layouts.py (see tests/generate_lua_layouts.py).
-- This covers every SUBSET-026 packet used by NRBC messages, including N_ITER
-- loops (also nested loops) and qualifier-controlled fields. Repeated fields
-- are annotated with their iteration path (e.g. [iter 0/2]). If a packet has no
-- known layout, or decoding does not consume exactly the packet content, the
-- content is shown as raw hex and the packet is marked with an expert notice.
--
-- Scope: only the current message language is decoded. The older system
-- version formats (SUBSET-039 chapter 6 and annexes) and the SUBSET-098
-- safe communication wrapper are not decoded; use the "offset" preference
-- to skip wrapper bytes in front of the NRBC message.

local nrbc = Proto("nrbc", "ERTMS/ETCS NRBC Message (SUBSET-039 v3.2.0)")
local nrbc_packet = Proto("nrbc_packet", "NRBC Packet (SUBSET-026 content)")

local nrbc_message_error = ProtoExpert.new("nrbc.message.error",
  "NRBC message does not conform to SUBSET-039", expert.group.MALFORMED, expert.severity.ERROR)
local nrbc_packet_error = ProtoExpert.new("nrbc.packet.error",
  "NRBC packet does not conform to SUBSET-039/SUBSET-026", expert.group.MALFORMED, expert.severity.ERROR)
local nrbc_packet_undecoded = ProtoExpert.new("nrbc.packet.undecoded",
  "NRBC packet content could not be dissected", expert.group.UNDECODED, expert.severity.WARN)
nrbc.experts = { nrbc_message_error }
nrbc_packet.experts = { nrbc_packet_error, nrbc_packet_undecoded }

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
hf.message_raw = ProtoField.string("nrbc.message.raw", "NRBC message raw data (hex)")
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
  hf.message_id, hf.length, hf.message_raw, hf.nid_c_rbc, hf.nid_rbc, hf.nid_engine, hf.nid_c_bg,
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
-- Auto-generated from tests/packet_layouts.py and SUBSET-026 v3.6.0 chapter 7.
-- Do not edit manually; regenerate with tests/generate_lua_layouts.py.

local FIELD_BITS = {
  A_NVMAXREDADH1 = 6,
  A_NVMAXREDADH2 = 6,
  A_NVMAXREDADH3 = 6,
  A_NVP12 = 6,
  A_NVP23 = 6,
  D_ADHESION = 15,
  D_AXLELOAD = 15,
  D_CURRENT = 15,
  D_DP = 15,
  D_ENDTIMERSTARTLOC = 15,
  D_GRADIENT = 15,
  D_LEVELTR = 15,
  D_LINK = 15,
  D_LX = 15,
  D_MAMODE = 15,
  D_NVOVTRP = 15,
  D_NVPOTRP = 15,
  D_NVROLL = 15,
  D_NVSTFF = 15,
  D_OL = 15,
  D_PBD = 15,
  D_PBDSR = 15,
  D_SECTIONTIMERSTOPLOC = 15,
  D_STARTOL = 15,
  D_STATIC = 15,
  D_SUITABILITY = 15,
  D_TRACKCOND = 15,
  D_TRACKINIT = 15,
  D_TRACTION = 15,
  D_TSR = 15,
  D_VALIDNV = 15,
  G_A = 8,
  G_PBDSR = 8,
  L_ACKLEVELTR = 15,
  L_ACKMAMODE = 15,
  L_ADHESION = 15,
  L_AXLELOAD = 15,
  L_ENDSECTION = 15,
  L_LX = 15,
  L_MAMODE = 15,
  L_NVKRINT = 5,
  L_PBDSR = 15,
  L_SECTION = 15,
  L_STOPLX = 15,
  L_TRACKCOND = 15,
  L_TRAIN = 12,
  L_TSR = 15,
  M_ADHESION = 1,
  M_AIRTIGHT = 2,
  M_AXLELOADCAT = 7,
  M_CURRENT = 10,
  M_LEVELTR = 3,
  M_LINEGAUGE = 8,
  M_LOADINGGAUGE = 8,
  M_MAMODE = 2,
  M_NVAVADH = 5,
  M_NVCONTACT = 2,
  M_NVDERUN = 1,
  M_NVEBCL = 4,
  M_NVKRINT = 5,
  M_NVKTINT = 5,
  M_NVKVINT = 7,
  M_PLATFORM = 4,
  M_TRACKCOND = 4,
  M_VERSION = 7,
  M_VOLTAGE = 4,
  NC_CDDIFF = 4,
  NC_CDTRAIN = 4,
  NC_DIFF = 4,
  NC_TRAIN = 15,
  NID_BG = 14,
  NID_C = 10,
  NID_CTRACTION = 10,
  NID_LX = 8,
  NID_NTC = 8,
  NID_OPERATIONAL = 32,
  NID_TSR = 8,
  N_AXLE = 10,
  N_ITER = 5,
  Q_DANGERPOINT = 1,
  Q_DIFF = 2,
  Q_ENDTIMER = 1,
  Q_FRONT = 1,
  Q_GDIR = 1,
  Q_LINKORIENTATION = 1,
  Q_LINKREACTION = 2,
  Q_LOCACC = 6,
  Q_LXSTATUS = 1,
  Q_MAMODE = 1,
  Q_NEWCOUNTRY = 1,
  Q_NVDRIVER_ADHES = 1,
  Q_NVEMRRLS = 1,
  Q_NVGUIPERM = 1,
  Q_NVINHSMICPERM = 1,
  Q_NVKINT = 1,
  Q_NVKVINTSET = 2,
  Q_NVLOCACC = 6,
  Q_NVSBFBPERM = 1,
  Q_NVSBTSMPERM = 1,
  Q_OVERLAP = 1,
  Q_PBDSR = 1,
  Q_PLATFORM = 2,
  Q_SECTIONTIMER = 1,
  Q_STOPLX = 1,
  Q_SUITABILITY = 2,
  Q_TRACKINIT = 1,
  T_EMA = 10,
  T_ENDTIMER = 10,
  T_NVCONTACT = 8,
  T_NVOVTRP = 8,
  T_OL = 10,
  T_SECTIONTIMER = 10,
  V_AXLELOAD = 7,
  V_DIFF = 7,
  V_EMA = 7,
  V_LX = 7,
  V_MAMODE = 7,
  V_MAXTRAIN = 7,
  V_NVALLOWOVTRP = 7,
  V_NVKVINT = 7,
  V_NVLIMSUPERV = 7,
  V_NVONSIGHT = 7,
  V_NVREL = 7,
  V_NVSHUNT = 7,
  V_NVSTFF = 7,
  V_NVSUPOVTRP = 7,
  V_NVUNFIT = 7,
  V_RELEASEDP = 7,
  V_RELEASEOL = 7,
  V_STATIC = 7,
  V_TSR = 7,
}

local ENUMS = {
  M_ADHESION = { [0]="Slippery rail", [1]="Non slippery rail" },
  M_AIRTIGHT = { [0]="Not fitted", [1]="Fitted" },
  M_AXLELOADCAT = { [0]="A", [1]="HS17", [2]="B1", [3]="B2", [4]="C2", [5]="C3", [6]="C4", [7]="D2", [8]="D3", [9]="D4", [10]="D4XL", [11]="E4", [12]="E5" },
  M_LEVELTR = { [0]="Level 0", [1]="Level NTC specified by NID_NTC", [2]="Level 1", [3]="Level 2", [4]="Level 3" },
  M_LOADINGGAUGE = { [0]="The train does not fit to any of the interoperable loading gauge profiles", [1]="G1", [2]="GA", [3]="GB", [4]="GC" },
  M_MAMODE = { [0]="On Sight", [1]="Shunting", [2]="Limited Supervision" },
  M_NVCONTACT = { [0]="Train trip", [1]="Apply service brake", [2]="No Reaction" },
  M_NVDERUN = { [0]="No", [1]="Yes" },
  M_NVEBCL = { [0]="Confidence level = 50 %", [1]="Confidence level = 90 %", [2]="Confidence level = 99 %", [3]="Confidence level = 99.9 %", [4]="Confidence level = 99.99%", [5]="Confidence level = 99.999 %", [6]="Confidence level = 99.9999 %", [7]="Confidence level = 99.99999 %", [8]="Confidence level = 99.999999 %", [9]="Confidence level = 99.9999999 %" },
  M_PLATFORM = { [0]="200 mm", [1]="300-380 mm", [2]="550 mm", [3]="580 mm", [4]="680 mm", [5]="685 mm", [6]="730 mm", [7]="760 mm", [8]="840 mm", [9]="900 mm", [10]="915 mm", [11]="920 mm", [12]="960 mm", [13]="1100 mm" },
  M_TRACKCOND = { [0]="Non stopping area. Initial state: stopping permitted", [1]="Tunnel stopping area. Initial state: no tunnel stopping area", [2]="Sound horn. Initial state: no request for sound horn", [3]="Powerless section - lower pantograph. Initial state: not powerless section", [4]="Radio hole (stop supervising T_NVCONTACT). Initial state: supervise T_NVCONTACT", [5]="Air tightness. Initial state: no request for air tightness", [6]="Switch off regenerative brake. Initial state: regenerative brake on", [7]="Switch off eddy current brake for service brake. Initial state: eddy current brake for service brake on", [8]="Switch off magnetic shoe brake. Initial state: magnetic shoe brake on", [9]="Powerless section - switch off the main power switch. Initial state: not powerless section", [10]="Switch off eddy current brake for emergency brake. Initial state: eddy current brake for emergency brake on" },
  M_VOLTAGE = { [0]="Line not fitted with any traction system", [1]="AC 25 kV 50 Hz", [2]="AC 15 kV 16.7 Hz", [3]="DC 3 kV", [4]="DC 1.5 kV", [5]="DC 600/750 V" },
  NC_CDDIFF = { [0]="Specific SSP applicable to Cant Deficiency 80 mm", [1]="Specific SSP applicable to Cant Deficiency 100 mm", [2]="Specific SSP applicable to Cant Deficiency 130 mm", [3]="Specific SSP applicable to Cant Deficiency 150 mm", [4]="Specific SSP applicable to Cant Deficiency 165 mm", [5]="Specific SSP applicable to Cant Deficiency 180 mm", [6]="Specific SSP applicable to Cant Deficiency 210 mm", [7]="Specific SSP applicable to Cant Deficiency 225 mm", [8]="Specific SSP applicable to Cant Deficiency 245 mm", [9]="Specific SSP applicable to Cant Deficiency 275 mm", [10]="Specific SSP applicable to Cant Deficiency 300 mm" },
  NC_CDTRAIN = { [0]="Cant Deficiency 80 mm", [1]="Cant Deficiency 100 mm", [2]="Cant Deficiency 130 mm", [3]="Cant Deficiency 150 mm", [4]="Cant Deficiency 165 mm", [5]="Cant Deficiency 180 mm", [6]="Cant Deficiency 210 mm", [7]="Cant Deficiency 225 mm", [8]="Cant Deficiency 245 mm", [9]="Cant Deficiency 275 mm", [10]="Cant Deficiency 300 mm" },
  NC_DIFF = { [0]="Specific SSP applicable to Freight train braked in P position", [1]="Specific SSP applicable to Freight train braked in G position", [2]="Specific SSP applicable to Passenger train" },
  Q_DANGERPOINT = { [0]="No danger point information", [1]="Danger point information to follow" },
  Q_DIFF = { [0]="Cant Deficiency specific category", [1]="Other specific category, replaces the Cant Deficiency SSP", [2]="Other specific category, does not replace the Cant Deficiency SSP" },
  Q_ENDTIMER = { [0]="No End section timer information", [1]="End section timer information to follow" },
  Q_FRONT = { [0]="Train length delay on validity end point of profile element.", [1]="No train length delay on validity end point of profile element" },
  Q_GDIR = { [0]="downhill", [1]="uphill" },
  Q_LINKORIENTATION = { [0]="The balise group is seen by the train in reverse direction", [1]="The balise group is seen by the train in nominal direction" },
  Q_LINKREACTION = { [0]="Train trip", [1]="Apply service brake", [2]="No Reaction" },
  Q_LXSTATUS = { [0]="LX is protected", [1]="LX is not protected" },
  Q_MAMODE = { [0]="derive the SvL from the MA", [1]="beginning of mode profile to be considered as the SvL" },
  Q_NEWCOUNTRY = { [0]="Same country / railway administration, no NID_C follows", [1]="Not the same country / railway administration, NID_C follows" },
  Q_NVDRIVER_ADHES = { [0]="Not allowed", [1]="Allowed" },
  Q_NVEMRRLS = { [0]="Revoke emergency brake command at standstill", [1]="Revoke emergency brake command when permitted speed supervision limit is no longer exceeded" },
  Q_NVGUIPERM = { [0]="No", [1]="Yes" },
  Q_NVINHSMICPERM = { [0]="No", [1]="Yes" },
  Q_NVKINT = { [0]="No integrated correction factors follow", [1]="Integrated correction factors follow" },
  Q_NVKVINTSET = { [0]="Freight trains", [1]="Conventional passenger trains" },
  Q_NVSBFBPERM = { [0]="No", [1]="Yes" },
  Q_NVSBTSMPERM = { [0]="No", [1]="Yes" },
  Q_OVERLAP = { [0]="No overlap information", [1]="Overlap information to follow" },
  Q_PBDSR = { [0]="EB intervention requested", [1]="SB intervention requested" },
  Q_PLATFORM = { [0]="Platform on left side", [1]="Platform on right side", [2]="Platform on both sides" },
  Q_SECTIONTIMER = { [0]="No Section Timer information", [1]="Section Timer information to follow" },
  Q_STOPLX = { [0]="No stop required", [1]="Stop required" },
  Q_SUITABILITY = { [0]="Loading gauge", [1]="Max axle load", [2]="Traction system" },
  Q_TRACKINIT = { [0]="No initial states to be resumed,  profile to follow", [1]="Empty profile, initial states to be resumed" },
}

local PACKET_LAYOUTS = {
  ["2|train2track"] = {
  {kind="field", name="M_VERSION", bits=7},
  {kind="iter", label="N_ITER", body={
    {kind="field", name="M_VERSION", bits=7}
  }}
},
  ["3|track2train"] = {
  {kind="field", name="D_VALIDNV", bits=15},
  {kind="field", name="NID_C", bits=10},
  {kind="iter", label="N_ITER", body={
    {kind="field", name="NID_C", bits=10}
  }},
  {kind="field", name="V_NVSHUNT", bits=7},
  {kind="field", name="V_NVSTFF", bits=7},
  {kind="field", name="V_NVONSIGHT", bits=7},
  {kind="field", name="V_NVLIMSUPERV", bits=7},
  {kind="field", name="V_NVUNFIT", bits=7},
  {kind="field", name="V_NVREL", bits=7},
  {kind="field", name="D_NVROLL", bits=15},
  {kind="field", name="Q_NVSBTSMPERM", bits=1},
  {kind="field", name="Q_NVEMRRLS", bits=1},
  {kind="field", name="Q_NVGUIPERM", bits=1},
  {kind="field", name="Q_NVSBFBPERM", bits=1},
  {kind="field", name="Q_NVINHSMICPERM", bits=1},
  {kind="field", name="V_NVALLOWOVTRP", bits=7},
  {kind="field", name="V_NVSUPOVTRP", bits=7},
  {kind="field", name="D_NVOVTRP", bits=15},
  {kind="field", name="T_NVOVTRP", bits=8},
  {kind="field", name="D_NVPOTRP", bits=15},
  {kind="field", name="M_NVCONTACT", bits=2},
  {kind="field", name="T_NVCONTACT", bits=8},
  {kind="field", name="M_NVDERUN", bits=1},
  {kind="field", name="D_NVSTFF", bits=15},
  {kind="field", name="Q_NVDRIVER_ADHES", bits=1},
  {kind="field", name="A_NVMAXREDADH1", bits=6},
  {kind="field", name="A_NVMAXREDADH2", bits=6},
  {kind="field", name="A_NVMAXREDADH3", bits=6},
  {kind="field", name="Q_NVLOCACC", bits=6},
  {kind="field", name="M_NVAVADH", bits=5},
  {kind="field", name="M_NVEBCL", bits=4},
  {kind="field", name="Q_NVKINT", bits=1},
  {kind="if", var="Q_NVKINT", eq=1, then_body={
    {kind="field", name="Q_NVKVINTSET", bits=2},
    {kind="field", name="A_NVP12", bits=6, cond={op="eq", var="Q_NVKVINTSET", value=1}},
    {kind="field", name="A_NVP23", bits=6, cond={op="eq", var="Q_NVKVINTSET", value=1}},
    {kind="field", name="V_NVKVINT", bits=7},
    {kind="field", name="M_NVKVINT", bits=7},
    {kind="field", name="M_NVKVINT", bits=7, cond={op="eq", var="Q_NVKVINTSET", value=1}},
    {kind="iter", label="N_ITER", body={
      {kind="field", name="V_NVKVINT", bits=7},
      {kind="field", name="M_NVKVINT", bits=7},
      {kind="field", name="M_NVKVINT", bits=7, cond={op="eq", var="Q_NVKVINTSET", value=1}}
    }},
    {kind="iter", label="N_ITER", body={
      {kind="field", name="Q_NVKVINTSET", bits=2},
      {kind="field", name="A_NVP12", bits=6, cond={op="eq", var="Q_NVKVINTSET", value=1}},
      {kind="field", name="A_NVP23", bits=6, cond={op="eq", var="Q_NVKVINTSET", value=1}},
      {kind="field", name="V_NVKVINT", bits=7},
      {kind="field", name="M_NVKVINT", bits=7},
      {kind="field", name="M_NVKVINT", bits=7, cond={op="eq", var="Q_NVKVINTSET", value=1}}
    }},
    {kind="iter", label="N_ITER(k)", body={
      {kind="field", name="V_NVKVINT", bits=7},
      {kind="field", name="M_NVKVINT", bits=7},
      {kind="field", name="M_NVKVINT", bits=7, cond={op="eq", var="Q_NVKVINTSET", value=1}}
    }},
    {kind="field", name="L_NVKRINT", bits=5},
    {kind="field", name="M_NVKRINT", bits=5},
    {kind="iter", label="N_ITER", body={
      {kind="field", name="L_NVKRINT", bits=5},
      {kind="field", name="M_NVKRINT", bits=5}
    }},
    {kind="field", name="M_NVKTINT", bits=5}
  }, else_body={

  }}
},
  ["5|track2train"] = {
  {kind="field", name="D_LINK", bits=15},
  {kind="field", name="Q_NEWCOUNTRY", bits=1},
  {kind="field", name="NID_C", bits=10, cond={op="eq", var="Q_NEWCOUNTRY", value=1}},
  {kind="field", name="NID_BG", bits=14},
  {kind="field", name="Q_LINKORIENTATION", bits=1},
  {kind="field", name="Q_LINKREACTION", bits=2},
  {kind="field", name="Q_LOCACC", bits=6},
  {kind="iter", label="N_ITER", body={
    {kind="field", name="D_LINK", bits=15},
    {kind="field", name="Q_NEWCOUNTRY", bits=1},
    {kind="field", name="NID_C", bits=10, cond={op="eq", var="Q_NEWCOUNTRY", value=1}},
    {kind="field", name="NID_BG", bits=14},
    {kind="field", name="Q_LINKORIENTATION", bits=1},
    {kind="field", name="Q_LINKREACTION", bits=2},
    {kind="field", name="Q_LOCACC", bits=6}
  }}
},
  ["5|train2track"] = {
  {kind="field", name="NID_OPERATIONAL", bits=32}
},
  ["11|train2track"] = {
  {kind="field", name="NC_CDTRAIN", bits=4},
  {kind="field", name="NC_TRAIN", bits=15},
  {kind="field", name="L_TRAIN", bits=12},
  {kind="field", name="V_MAXTRAIN", bits=7},
  {kind="field", name="M_LOADINGGAUGE", bits=8},
  {kind="field", name="M_AXLELOADCAT", bits=7},
  {kind="field", name="M_AIRTIGHT", bits=2},
  {kind="field", name="N_AXLE", bits=10},
  {kind="iter", label="N_ITER", body={
    {kind="field", name="M_VOLTAGE", bits=4},
    {kind="field", name="NID_CTRACTION", bits=10, cond={op="ne", var="M_VOLTAGE", value=0}}
  }},
  {kind="iter", label="N_ITER", body={
    {kind="field", name="NID_NTC", bits=8}
  }}
},
  ["15|track2train"] = {
  {kind="field", name="V_EMA", bits=7},
  {kind="field", name="T_EMA", bits=10},
  {kind="iter", label="N_ITER", body={
    {kind="field", name="L_SECTION", bits=15},
    {kind="field", name="Q_SECTIONTIMER", bits=1},
    {kind="field", name="T_SECTIONTIMER", bits=10, cond={op="eq", var="Q_SECTIONTIMER", value=1}},
    {kind="field", name="D_SECTIONTIMERSTOPLOC", bits=15, cond={op="eq", var="Q_SECTIONTIMER", value=1}}
  }},
  {kind="field", name="L_ENDSECTION", bits=15},
  {kind="field", name="Q_SECTIONTIMER", bits=1},
  {kind="field", name="T_SECTIONTIMER", bits=10, cond={op="eq", var="Q_SECTIONTIMER", value=1}},
  {kind="field", name="D_SECTIONTIMERSTOPLOC", bits=15, cond={op="eq", var="Q_SECTIONTIMER", value=1}},
  {kind="field", name="Q_ENDTIMER", bits=1},
  {kind="field", name="T_ENDTIMER", bits=10, cond={op="eq", var="Q_ENDTIMER", value=1}},
  {kind="field", name="D_ENDTIMERSTARTLOC", bits=15, cond={op="eq", var="Q_ENDTIMER", value=1}},
  {kind="field", name="Q_DANGERPOINT", bits=1},
  {kind="field", name="D_DP", bits=15, cond={op="eq", var="Q_DANGERPOINT", value=1}},
  {kind="field", name="V_RELEASEDP", bits=7, cond={op="eq", var="Q_DANGERPOINT", value=1}},
  {kind="field", name="Q_OVERLAP", bits=1},
  {kind="field", name="D_STARTOL", bits=15, cond={op="eq", var="Q_OVERLAP", value=1}},
  {kind="field", name="T_OL", bits=10, cond={op="eq", var="Q_OVERLAP", value=1}},
  {kind="field", name="D_OL", bits=15, cond={op="eq", var="Q_OVERLAP", value=1}},
  {kind="field", name="V_RELEASEOL", bits=7, cond={op="eq", var="Q_OVERLAP", value=1}}
},
  ["21|track2train"] = {
  {kind="field", name="D_GRADIENT", bits=15},
  {kind="field", name="Q_GDIR", bits=1},
  {kind="field", name="G_A", bits=8},
  {kind="iter", label="N_ITER", body={
    {kind="field", name="D_GRADIENT", bits=15},
    {kind="field", name="Q_GDIR", bits=1},
    {kind="field", name="G_A", bits=8}
  }}
},
  ["27|track2train"] = {
  {kind="field", name="D_STATIC", bits=15},
  {kind="field", name="V_STATIC", bits=7},
  {kind="field", name="Q_FRONT", bits=1},
  {kind="iter", label="N_ITER", body={
    {kind="field", name="Q_DIFF", bits=2},
    {kind="field", name="NC_CDDIFF", bits=4, cond={op="eq", var="Q_DIFF", value=0}},
    {kind="field", name="NC_DIFF", bits=4, cond={op="in", var="Q_DIFF", values={1,2}}},
    {kind="field", name="V_DIFF", bits=7}
  }},
  {kind="iter", label="N_ITER", body={
    {kind="field", name="D_STATIC", bits=15},
    {kind="field", name="V_STATIC", bits=7},
    {kind="field", name="Q_FRONT", bits=1},
    {kind="iter", label="N_ITER(k)", body={
      {kind="field", name="Q_DIFF", bits=2},
      {kind="field", name="NC_CDDIFF", bits=4, cond={op="eq", var="Q_DIFF", value=0}},
      {kind="field", name="NC_DIFF", bits=4, cond={op="in", var="Q_DIFF", values={1,2}}},
      {kind="field", name="V_DIFF", bits=7}
    }}
  }}
},
  ["39|track2train"] = {
  {kind="field", name="D_TRACTION", bits=15},
  {kind="field", name="M_VOLTAGE", bits=4},
  {kind="field", name="NID_CTRACTION", bits=10, cond={op="ne", var="M_VOLTAGE", value=0}}
},
  ["40|track2train"] = {
  {kind="field", name="D_CURRENT", bits=15},
  {kind="field", name="M_CURRENT", bits=10}
},
  ["41|track2train"] = {
  {kind="field", name="D_LEVELTR", bits=15},
  {kind="field", name="M_LEVELTR", bits=3},
  {kind="field", name="NID_NTC", bits=8, cond={op="eq", var="M_LEVELTR", value=1}},
  {kind="field", name="L_ACKLEVELTR", bits=15},
  {kind="iter", label="N_ITER", body={
    {kind="field", name="M_LEVELTR", bits=3},
    {kind="field", name="NID_NTC", bits=8, cond={op="eq", var="M_LEVELTR", value=1}},
    {kind="field", name="L_ACKLEVELTR", bits=15}
  }}
},
  ["51|track2train"] = {
  {kind="field", name="Q_TRACKINIT", bits=1},
  {kind="if", var="Q_TRACKINIT", eq=1, then_body={
    {kind="field", name="D_TRACKINIT", bits=15}
  }, else_body={
    {kind="field", name="D_AXLELOAD", bits=15},
    {kind="field", name="L_AXLELOAD", bits=15},
    {kind="field", name="Q_FRONT", bits=1},
    {kind="iter", label="N_ITER", body={
      {kind="field", name="M_AXLELOADCAT", bits=7},
      {kind="field", name="V_AXLELOAD", bits=7}
    }},
    {kind="iter", label="N_ITER", body={
      {kind="field", name="D_AXLELOAD", bits=15},
      {kind="field", name="L_AXLELOAD", bits=15},
      {kind="field", name="Q_FRONT", bits=1},
      {kind="iter", label="N_ITER(k)", body={
        {kind="field", name="M_AXLELOADCAT", bits=7},
        {kind="field", name="V_AXLELOAD", bits=7}
      }}
    }}
  }}
},
  ["52|track2train"] = {
  {kind="field", name="Q_TRACKINIT", bits=1},
  {kind="if", var="Q_TRACKINIT", eq=1, then_body={
    {kind="field", name="D_TRACKINIT", bits=15}
  }, else_body={
    {kind="field", name="D_PBD", bits=15},
    {kind="field", name="Q_GDIR", bits=1},
    {kind="field", name="G_PBDSR", bits=8},
    {kind="field", name="Q_PBDSR", bits=1},
    {kind="field", name="D_PBDSR", bits=15},
    {kind="field", name="L_PBDSR", bits=15},
    {kind="iter", label="N_ITER", body={
      {kind="field", name="D_PBD", bits=15},
      {kind="field", name="Q_GDIR", bits=1},
      {kind="field", name="G_PBDSR", bits=8},
      {kind="field", name="Q_PBDSR", bits=1},
      {kind="field", name="D_PBDSR", bits=15},
      {kind="field", name="L_PBDSR", bits=15}
    }}
  }}
},
  ["65|track2train"] = {
  {kind="field", name="NID_TSR", bits=8},
  {kind="field", name="D_TSR", bits=15},
  {kind="field", name="L_TSR", bits=15},
  {kind="field", name="Q_FRONT", bits=1},
  {kind="field", name="V_TSR", bits=7}
},
  ["66|track2train"] = {
  {kind="field", name="NID_TSR", bits=8}
},
  ["68|track2train"] = {
  {kind="field", name="Q_TRACKINIT", bits=1},
  {kind="if", var="Q_TRACKINIT", eq=1, then_body={
    {kind="field", name="D_TRACKINIT", bits=15}
  }, else_body={
    {kind="field", name="D_TRACKCOND", bits=15},
    {kind="field", name="L_TRACKCOND", bits=15},
    {kind="field", name="M_TRACKCOND", bits=4},
    {kind="iter", label="N_ITER", body={
      {kind="field", name="D_TRACKCOND", bits=15},
      {kind="field", name="L_TRACKCOND", bits=15},
      {kind="field", name="M_TRACKCOND", bits=4}
    }}
  }}
},
  ["69|track2train"] = {
  {kind="field", name="Q_TRACKINIT", bits=1},
  {kind="if", var="Q_TRACKINIT", eq=1, then_body={
    {kind="field", name="D_TRACKINIT", bits=15}
  }, else_body={
    {kind="field", name="D_TRACKCOND", bits=15},
    {kind="field", name="L_TRACKCOND", bits=15},
    {kind="field", name="M_PLATFORM", bits=4},
    {kind="field", name="Q_PLATFORM", bits=2},
    {kind="iter", label="N_ITER", body={
      {kind="field", name="D_TRACKCOND", bits=15},
      {kind="field", name="L_TRACKCOND", bits=15},
      {kind="field", name="M_PLATFORM", bits=4},
      {kind="field", name="Q_PLATFORM", bits=2}
    }}
  }}
},
  ["70|track2train"] = {
  {kind="field", name="Q_TRACKINIT", bits=1},
  {kind="if", var="Q_TRACKINIT", eq=1, then_body={
    {kind="field", name="D_TRACKINIT", bits=15}
  }, else_body={
    {kind="field", name="D_SUITABILITY", bits=15},
    {kind="field", name="Q_SUITABILITY", bits=2},
    {kind="field", name="M_LINEGAUGE", bits=8, cond={op="eq", var="Q_SUITABILITY", value=0}},
    {kind="field", name="M_AXLELOADCAT", bits=7, cond={op="eq", var="Q_SUITABILITY", value=1}},
    {kind="field", name="M_VOLTAGE", bits=4, cond={op="eq", var="Q_SUITABILITY", value=2}},
    {kind="field", name="NID_CTRACTION", bits=10, cond={op="and", conds={{op="eq", var="Q_SUITABILITY", value=2},{op="ne", var="M_VOLTAGE", value=0}}}},
    {kind="iter", label="N_ITER", body={
      {kind="field", name="D_SUITABILITY", bits=15},
      {kind="field", name="Q_SUITABILITY", bits=2},
      {kind="field", name="M_LINEGAUGE", bits=8, cond={op="eq", var="Q_SUITABILITY", value=0}},
      {kind="field", name="M_AXLELOADCAT", bits=7, cond={op="eq", var="Q_SUITABILITY", value=1}},
      {kind="field", name="M_VOLTAGE", bits=4, cond={op="eq", var="Q_SUITABILITY", value=2}},
      {kind="field", name="NID_CTRACTION", bits=10, cond={op="and", conds={{op="eq", var="Q_SUITABILITY", value=2},{op="ne", var="M_VOLTAGE", value=0}}}}
    }}
  }}
},
  ["71|track2train"] = {
  {kind="field", name="D_ADHESION", bits=15},
  {kind="field", name="L_ADHESION", bits=15},
  {kind="field", name="M_ADHESION", bits=1}
},
  ["80|track2train"] = {
  {kind="field", name="D_MAMODE", bits=15},
  {kind="field", name="M_MAMODE", bits=2},
  {kind="field", name="V_MAMODE", bits=7},
  {kind="field", name="L_MAMODE", bits=15},
  {kind="field", name="L_ACKMAMODE", bits=15},
  {kind="field", name="Q_MAMODE", bits=1},
  {kind="iter", label="N_ITER", body={
    {kind="field", name="D_MAMODE", bits=15},
    {kind="field", name="M_MAMODE", bits=2},
    {kind="field", name="V_MAMODE", bits=7},
    {kind="field", name="L_MAMODE", bits=15},
    {kind="field", name="L_ACKMAMODE", bits=15},
    {kind="field", name="Q_MAMODE", bits=1}
  }}
},
  ["88|track2train"] = {
  {kind="field", name="NID_LX", bits=8},
  {kind="field", name="D_LX", bits=15},
  {kind="field", name="L_LX", bits=15},
  {kind="field", name="Q_LXSTATUS", bits=1},
  {kind="if", var="Q_LXSTATUS", eq=1, then_body={
    {kind="field", name="V_LX", bits=7},
    {kind="field", name="Q_STOPLX", bits=1},
    {kind="field", name="L_STOPLX", bits=15, cond={op="eq", var="Q_STOPLX", value=1}}
  }, else_body={

  }}
},
}


-- ---------------------------------------------------------------------------
-- Packet content field registry and layout interpreter
-- ---------------------------------------------------------------------------
local pkt_hf = {}
local function get_pkt_hf(name)
  if pkt_hf[name] then return pkt_hf[name] end
  local bits = FIELD_BITS[name] or 8
  local abbrev = "nrbc.pkt." .. string.lower(name)
  local values = ENUMS[name]
  local hf
  if bits <= 8 then
    hf = ProtoField.uint8(abbrev, name, base.DEC, values)
  elseif bits <= 16 then
    hf = ProtoField.uint16(abbrev, name, base.DEC, values)
  elseif bits <= 24 then
    hf = ProtoField.uint24(abbrev, name, base.DEC, values)
  else
    hf = ProtoField.uint32(abbrev, name, base.DEC, values)
  end
  pkt_hf[name] = hf
  return hf
end

-- Register all packet content fields for the tree and display filters.
for name in pairs(FIELD_BITS) do
  table.insert(nrbc.fields, get_pkt_hf(name))
end

local function eval_cond(cond, ctx)
  if cond == nil then return true end
  local op = cond.op
  if op == "eq" then return ctx[cond.var] == cond.value end
  if op == "ne" then return ctx[cond.var] ~= cond.value end
  if op == "in" then
    for _, v in ipairs(cond.values) do
      if ctx[cond.var] == v then return true end
    end
    return false
  end
  if op == "and" then
    for _, c in ipairs(cond.conds) do
      if not eval_cond(c, ctx) then return false end
    end
    return true
  end
  if op == "or" then
    for _, c in ipairs(cond.conds) do
      if eval_cond(c, ctx) then return true end
    end
    return false
  end
  error("unknown condition " .. tostring(op))
end

-- Walk a packet layout and record the decoded fields as cursor events.
-- path holds the iteration indices (e.g. "0/2") used to annotate repeated fields.
local function decode_layout(nodes, c, ctx, path)
  for _, node in ipairs(nodes) do
    if node.kind == "field" then
      if eval_cond(node.cond, ctx) then
        local value = c:field(get_pkt_hf(node.name), node.bits)
        if value == nil then return false end
        ctx[node.name] = value
        c.events[#c.events].path = path
      end
    elseif node.kind == "if" then
      local branch = (ctx[node.var] == node.eq) and node.then_body or node.else_body
      if not decode_layout(branch, c, ctx, path) then return false end
    elseif node.kind == "iter" then
      local count = c:field(get_pkt_hf("N_ITER"), 5)
      if count == nil then return false end
      c.events[#c.events].path = path
      for i = 0, count - 1 do
        local child_path = (path == "" and tostring(i) or path .. "/" .. i)
        if not decode_layout(node.body, c, ctx, child_path) then return false end
      end
    else
      error("unknown layout node " .. tostring(node.kind))
    end
  end
  return true
end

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

local function set_message_error(ctx, message)
  if ctx.message_error == nil then
    ctx.message_error = message
  end
end

local function set_packet_warning(ctx, message)
  if ctx.packet_warning == nil then
    ctx.packet_warning = message
  end
end

local function fail_packet(ctx, message)
  ctx.fatal_error = message
  return false
end

-- Parse one packet starting at the cursor. The packet layout table is
-- chosen from the message context, because packet numbers are direction
-- dependent. L_PACKET gives the total packet size in bits, header included,
-- so the cursor can jump exactly to the next packet. Unknown, disallowed, or
-- duplicate packets are marked and shown as raw data; malformed headers make
-- the whole message an error.
local function parse_packet(c, ctx)
  local packet_start = c.pos
  local packet_id = read_bits(c.tvb, packet_start, 8)
  local packet_table = ctx.packet_context == "train2track" and PACKETS_TRAIN2TRACK or PACKETS_TRACK2TRAIN
  local p = packet_table[packet_id]
  local track_to_train = ctx.packet_context ~= "train2track"
  local dir = track_to_train
  local scale = track_to_train
  if p then
    dir = p.dir
    scale = p.scale
  end

  local rule_error = nil
  if p == nil then
    rule_error = string.format("Unknown packet %d in %s context", packet_id, ctx.packet_context)
  elseif ctx.allowed_packets and not ctx.allowed_packets[packet_id] then
    rule_error = string.format("Packet %d is not allowed in this message", packet_id)
  -- SUBSET-039 section 5.1.1.7: duplicate packet types are forbidden except
  -- for TSR (65), TSR revocation (66) and level crossing information (88).
  elseif ctx.seen_packets[packet_id] and packet_id ~= 65 and packet_id ~= 66 and packet_id ~= 88 then
    rule_error = string.format("Duplicate packet %d is not allowed", packet_id)
  end
  ctx.seen_packets[packet_id] = true
  if rule_error then
    set_message_error(ctx, rule_error)
  end

  local child = Cursor.new(c.tvb, c.pos, c.end_pos)
  child.pos = c.pos
  if not child:field(hf.packet_id, 8) then
    return fail_packet(ctx, "Truncated NRBC packet header")
  end
  if dir and child:field(hf.packet_dir, 2) == nil then
    return fail_packet(ctx, "Truncated NRBC packet direction")
  end
  local l_packet = child:field(hf.packet_length, 13)
  if l_packet == nil then
    return fail_packet(ctx, "Truncated NRBC packet length")
  end
  if scale and child:field(hf.packet_scale, 2) == nil then
    return fail_packet(ctx, "Truncated NRBC packet scale")
  end
  local header_used = child.pos - packet_start
  local content_start = child.pos
  local declared_end = packet_start + l_packet
  local length_error = nil
  if l_packet < header_used then
    length_error = string.format("Packet %d has an invalid L_PACKET", packet_id)
  elseif declared_end > c.end_pos then
    length_error = string.format("Packet %d extends beyond the NRBC message", packet_id)
  end
  if length_error then
    set_message_error(ctx, length_error)
  end
  local content_end = length_error and c.end_pos or declared_end
  local content_bits = content_end - content_start
  local layout = nil
  if p and not rule_error and not length_error then
    layout = PACKET_LAYOUTS[string.format("%d", packet_id) .. "|" .. ctx.packet_context]
  end
  local decoded = false
  local packet_expert = nil
  local packet_error_text = nil
  if rule_error or length_error then
    packet_expert = nrbc_packet_error
    packet_error_text = rule_error or length_error
  elseif layout == nil then
    packet_expert = nrbc_packet_undecoded
    packet_error_text = "No SUBSET-026 layout is available for this packet"
    set_packet_warning(ctx, packet_error_text)
  else
    local content_cursor = Cursor.new(c.tvb, content_start, content_end)
    local ok, result = pcall(decode_layout, layout, content_cursor, {}, "")
    if ok and result and content_cursor.pos == content_end then
      for _, ev in ipairs(content_cursor.events) do
        table.insert(child.events, ev)
      end
      child.pos = content_end
      decoded = true
    else
      packet_expert = nrbc_packet_error
      packet_error_text = "Packet content does not match the SUBSET-026 layout"
      set_message_error(ctx, packet_error_text)
    end
  end
  if not decoded then
    child:hex_field(hf.packet_content, content_start, content_bits)
  end

  c.pos = length_error and c.end_pos or declared_end
  local packet_name = p and p.name or "Unknown/unsupported"
  local label = string.format("Packet %d: %s", packet_id, packet_name)
  table.insert(c.events, {
    kind = "group", label = label, pos = packet_start, end_pos = c.pos,
    children = child.events, proto = nrbc_packet,
    expert = packet_expert, error_text = packet_error_text,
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
      ctx.fatal_error = string.format("Missing mandatory packet %d", required_id)
      return false
    end
  end
  return true
end

-- Main entry point used by both heuristics. Returns a cursor for recognized
-- NRBC messages, including error cursors for invalid ones, and nil for payloads
-- that are not plausible NRBC candidates.
-- Validation invariant: the parsed content, padded to whole bytes, must be
-- exactly L_MESSAGE bytes long and L_MESSAGE must equal the payload size.
local function parse(tvb)
  local offset = tonumber(nrbc.prefs.offset) or 0
  if offset < 0 or offset > tvb:len() then
    return nil
  end
  local start_bit = offset * 8
  local total_bits = tvb:len() * 8
  if start_bit + 8 > total_bits then
    return nil
  end
  local msg_id = read_bits(tvb, start_bit, 8)
  local def = MESSAGES[msg_id]
  local payload_len = tvb:len() - offset
  local c = Cursor.new(tvb, start_bit, total_bits)
  c.msg_id = msg_id
  c.def = def
  c.start_bit = start_bit
  c.l_message = payload_len

  local function fail(message)
    c.error = message
    c.fatal = true
    return c
  end

  if start_bit + 18 > total_bits then
    if def then
      return fail("Payload is too short for an NRBC header")
    end
    return nil
  end
  local l_message = read_bits(tvb, start_bit + 8, 10)
  if def == nil then
    if l_message ~= payload_len or payload_len < 16 then
      return nil
    end
    return fail(string.format("Unknown NRBC message ID %d", msg_id))
  end
  if l_message ~= payload_len then
    return fail(string.format("L_MESSAGE is %d bytes, but the payload is %d bytes", l_message, payload_len))
  end
  local header_bits = def.life_sign and LIFE_SIGN_HEADER_BITS or STANDARD_HEADER_BITS
  if l_message * 8 < header_bits then
    return fail("Payload is shorter than the NRBC header")
  end

  local ctx = { seen_packets = {}, required_packets = {}, allowed_packets = nil, packet_context = def.packets }
  if def.life_sign then
    if not parse_life_sign_header(c) then
      return fail("Invalid Life Sign header")
    end
  elseif not parse_standard_header(c) then
    return fail("Invalid standard NRBC header")
  end
  if not def.body(c, ctx) then
    return fail(def.name .. " body does not conform to SUBSET-039")
  end
  if def.packets and not parse_packets(c, ctx) then
    return fail(ctx.fatal_error or ctx.message_error or "Invalid or missing NRBC packets")
  end

  local used_bits = c.pos - start_bit
  local padded_bits = math.ceil(used_bits / 8) * 8
  if padded_bits ~= l_message * 8 then
    return fail("Message content and padding do not match L_MESSAGE")
  end
  if padded_bits > used_bits then
    c:text(c.pos, padded_bits - used_bits,
      string.format("Padding: %d bit(s)", padded_bits - used_bits))
  end

  c.error = ctx.message_error
  c.warning = ctx.packet_warning
  c.fatal = false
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
      if e.path and e.path ~= "" then
        item:append_text(string.format(" [iter %s]", e.path))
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
      local sub
      if e.proto then
        sub = tree:add(e.proto, tvb(b0, b1 - b0))
        sub:set_text(e.label)
      else
        sub = tree:add(e.label, tvb(b0, b1 - b0))
      end
      if e.expert then
        if e.error_text then
          sub:add_proto_expert_info(e.expert, e.error_text)
        else
          sub:add_proto_expert_info(e.expert)
        end
      end
      if show_bits then
        sub:append_text(string.format(" [bits %d..%d]", e.pos - start_bit, e.end_pos - 1 - start_bit))
      end
      render_events(e.children, tvb, sub, show_bits, start_bit)
    end
  end
end

local function hex_dump(tvb, offset, length)
  local parts = {}
  for i = 0, length - 1 do
    parts[i + 1] = string.format("%02X", tvb(offset + i, 1):uint())
  end
  return table.concat(parts, " ")
end

local function render_message_error(c, tvb, pinfo, tree)
  local offset = c.start_bit / 8
  local length = tvb:len() - offset
  local range = tvb(offset, length)
  local top = tree:add(nrbc, range)
  local name = c.def and c.def.name or "Unknown message"
  top:set_text(string.format("NRBC %s (%d) - ERROR", name, c.msg_id))
  top:add(hf.message_id, tvb(offset, 1), c.msg_id)
  top:add_proto_expert_info(nrbc_message_error, c.error)
  top:add(hf.message_raw, range, hex_dump(tvb, offset, length))
  pinfo.cols.protocol:set("NRBC")
  pinfo.cols.info:set(string.format("NRBC ERROR %d: %s", c.msg_id, c.error))
end

-- Heuristic dissector for TCP and UDP payloads. Returning false lets other
-- dissectors handle the packet; returning true keeps the NRBC dissection.
local function nrbc_heuristic(tvb, pinfo, tree)
  local c = parse(tvb)
  if c == nil then
    return false
  end
  if c.fatal then
    render_message_error(c, tvb, pinfo, tree)
    return true
  end
  local offset = c.start_bit / 8
  local top = tree:add(nrbc, tvb(offset, c.l_message))
  top:set_text(string.format("NRBC %s (%d) %s", c.def.name, c.msg_id, c.def.direction))
  if c.error then
    top:add_proto_expert_info(nrbc_message_error, c.error)
    top:append_text(" [ERROR]")
  elseif c.warning then
    top:append_text(" [packet data undecoded]")
  end
  render_events(c.events, tvb, top, nrbc.prefs.show_bit_offsets, c.start_bit)
  pinfo.cols.protocol:set("NRBC")
  if c.error then
    pinfo.cols.info:set(string.format("NRBC ERROR %d: %s", c.msg_id, c.error))
  elseif c.warning then
    pinfo.cols.info:set(string.format("%d %s (packet data undecoded)", c.msg_id, c.def.name))
  else
    pinfo.cols.info:set(string.format("%d %s", c.msg_id, c.def.name))
  end
  return true
end

nrbc:register_heuristic("tcp", nrbc_heuristic)
nrbc:register_heuristic("udp", nrbc_heuristic)
