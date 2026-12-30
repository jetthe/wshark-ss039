"""Declarative SUBSET-026 v3.6.0 chapter 7 layouts for the packets used in NRBC messages.

This module is the single source of truth for packet content layouts. It is used by:
- tests/packet_decoder.py to compute the expected decoded fields of every generated packet
- tests/generate_lua_layouts.py to generate the Lua layout tables inside subset039_nrbc.lua

Node types:
- F(name, bits, cond=None): one field. cond is None or a condition tuple.
- IF(var, eq, then_body, else_body=None): conditional block.
- ITER(label, body): read a 5-bit N_ITER counter (label is the displayed name) and
  repeat body that many times.

Conditions are tuples:
- ('eq', var, value) / ('ne', var, value) / ('in', var, [values])
- ('and', [cond, ...]) / ('or', [cond, ...])
Conditions are evaluated against the values of the fields read so far (by base name).
"""


def F(name, bits, cond=None):
    return {'kind': 'field', 'name': name, 'bits': bits, 'cond': cond}


def IF(var, eq, then_body, else_body=None):
    return {'kind': 'if', 'var': var, 'eq': eq, 'then': then_body, 'else': else_body or []}


def ITER(label, body):
    return {'kind': 'iter', 'label': label, 'body': body}


def diff_nodes():
    # Q_DIFF(n)/(k,m) followed by the conditional national/different category values
    return [
        F('Q_DIFF', 2),
        F('NC_CDDIFF', 4, ('eq', 'Q_DIFF', 0)),
        F('NC_DIFF', 4, ('in', 'Q_DIFF', [1, 2])),
        F('V_DIFF', 7),
    ]


LAYOUTS = {
    # ---------------- track to train ----------------
    (3, 'track2train'): [
        F('D_VALIDNV', 15),
        F('NID_C', 10),
        # N_ITER repeats only the additional national area identities NID_C(k)
        ITER('N_ITER', [F('NID_C', 10)]),
        F('V_NVSHUNT', 7), F('V_NVSTFF', 7), F('V_NVONSIGHT', 7),
        F('V_NVLIMSUPERV', 7), F('V_NVUNFIT', 7), F('V_NVREL', 7),
        F('D_NVROLL', 15),
        F('Q_NVSBTSMPERM', 1), F('Q_NVEMRRLS', 1), F('Q_NVGUIPERM', 1),
        F('Q_NVSBFBPERM', 1), F('Q_NVINHSMICPERM', 1),
        F('V_NVALLOWOVTRP', 7), F('V_NVSUPOVTRP', 7),
        F('D_NVOVTRP', 15), F('T_NVOVTRP', 8), F('D_NVPOTRP', 15),
        F('M_NVCONTACT', 2), F('T_NVCONTACT', 8), F('M_NVDERUN', 1), F('D_NVSTFF', 15),
        F('Q_NVDRIVER_ADHES', 1),
        F('A_NVMAXREDADH1', 6), F('A_NVMAXREDADH2', 6), F('A_NVMAXREDADH3', 6),
        F('Q_NVLOCACC', 6), F('M_NVAVADH', 5), F('M_NVEBCL', 4),
        F('Q_NVKINT', 1),
        IF('Q_NVKINT', 1, [
            F('Q_NVKVINTSET', 2),
            F('A_NVP12', 6, ('eq', 'Q_NVKVINTSET', 1)),
            F('A_NVP23', 6, ('eq', 'Q_NVKVINTSET', 1)),
            F('V_NVKVINT', 7),
            F('M_NVKVINT', 7),
            F('M_NVKVINT', 7, ('eq', 'Q_NVKVINTSET', 1)),
            ITER('N_ITER', [
                F('V_NVKVINT', 7), F('M_NVKVINT', 7),
                F('M_NVKVINT', 7, ('eq', 'Q_NVKVINTSET', 1)),
            ]),
            ITER('N_ITER', [
                F('Q_NVKVINTSET', 2),
                F('A_NVP12', 6, ('eq', 'Q_NVKVINTSET', 1)),
                F('A_NVP23', 6, ('eq', 'Q_NVKVINTSET', 1)),
                F('V_NVKVINT', 7), F('M_NVKVINT', 7),
                F('M_NVKVINT', 7, ('eq', 'Q_NVKVINTSET', 1)),
            ]),
            ITER('N_ITER(k)', [
                F('V_NVKVINT', 7), F('M_NVKVINT', 7),
                F('M_NVKVINT', 7, ('eq', 'Q_NVKVINTSET', 1)),
            ]),
            F('L_NVKRINT', 5), F('M_NVKRINT', 5),
            ITER('N_ITER', [F('L_NVKRINT', 5), F('M_NVKRINT', 5)]),
            F('M_NVKTINT', 5),
        ]),
    ],
    (5, 'track2train'): [
        F('D_LINK', 15),
        F('Q_NEWCOUNTRY', 1),
        F('NID_C', 10, ('eq', 'Q_NEWCOUNTRY', 1)),
        F('NID_BG', 14),
        F('Q_LINKORIENTATION', 1), F('Q_LINKREACTION', 2), F('Q_LOCACC', 6),
        ITER('N_ITER', [
            F('D_LINK', 15),
            F('Q_NEWCOUNTRY', 1),
            F('NID_C', 10, ('eq', 'Q_NEWCOUNTRY', 1)),
            F('NID_BG', 14),
            F('Q_LINKORIENTATION', 1), F('Q_LINKREACTION', 2), F('Q_LOCACC', 6),
        ]),
    ],
    (15, 'track2train'): [
        F('V_EMA', 7), F('T_EMA', 10),
        ITER('N_ITER', [
            F('L_SECTION', 15),
            F('Q_SECTIONTIMER', 1),
            F('T_SECTIONTIMER', 10, ('eq', 'Q_SECTIONTIMER', 1)),
            F('D_SECTIONTIMERSTOPLOC', 15, ('eq', 'Q_SECTIONTIMER', 1)),
        ]),
        F('L_ENDSECTION', 15),
        F('Q_SECTIONTIMER', 1),
        F('T_SECTIONTIMER', 10, ('eq', 'Q_SECTIONTIMER', 1)),
        F('D_SECTIONTIMERSTOPLOC', 15, ('eq', 'Q_SECTIONTIMER', 1)),
        F('Q_ENDTIMER', 1),
        F('T_ENDTIMER', 10, ('eq', 'Q_ENDTIMER', 1)),
        F('D_ENDTIMERSTARTLOC', 15, ('eq', 'Q_ENDTIMER', 1)),
        F('Q_DANGERPOINT', 1),
        F('D_DP', 15, ('eq', 'Q_DANGERPOINT', 1)),
        F('V_RELEASEDP', 7, ('eq', 'Q_DANGERPOINT', 1)),
        F('Q_OVERLAP', 1),
        F('D_STARTOL', 15, ('eq', 'Q_OVERLAP', 1)),
        F('T_OL', 10, ('eq', 'Q_OVERLAP', 1)),
        F('D_OL', 15, ('eq', 'Q_OVERLAP', 1)),
        F('V_RELEASEOL', 7, ('eq', 'Q_OVERLAP', 1)),
    ],
    (21, 'track2train'): [
        F('D_GRADIENT', 15), F('Q_GDIR', 1), F('G_A', 8),
        ITER('N_ITER', [F('D_GRADIENT', 15), F('Q_GDIR', 1), F('G_A', 8)]),
    ],
    (27, 'track2train'): [
        F('D_STATIC', 15), F('V_STATIC', 7), F('Q_FRONT', 1),
        ITER('N_ITER', diff_nodes()),
        ITER('N_ITER', [
            F('D_STATIC', 15), F('V_STATIC', 7), F('Q_FRONT', 1),
            ITER('N_ITER(k)', diff_nodes()),
        ]),
    ],
    (39, 'track2train'): [
        F('D_TRACTION', 15), F('M_VOLTAGE', 4),
        F('NID_CTRACTION', 10, ('ne', 'M_VOLTAGE', 0)),
    ],
    (40, 'track2train'): [
        F('D_CURRENT', 15), F('M_CURRENT', 10),
    ],
    (41, 'track2train'): [
        F('D_LEVELTR', 15), F('M_LEVELTR', 3),
        F('NID_NTC', 8, ('eq', 'M_LEVELTR', 1)),
        F('L_ACKLEVELTR', 15),
        ITER('N_ITER', [
            F('M_LEVELTR', 3),
            F('NID_NTC', 8, ('eq', 'M_LEVELTR', 1)),
            F('L_ACKLEVELTR', 15),
        ]),
    ],
    (51, 'track2train'): [
        F('Q_TRACKINIT', 1),
        IF('Q_TRACKINIT', 1, [F('D_TRACKINIT', 15)], [
            F('D_AXLELOAD', 15), F('L_AXLELOAD', 15), F('Q_FRONT', 1),
            ITER('N_ITER', [F('M_AXLELOADCAT', 7), F('V_AXLELOAD', 7)]),
            ITER('N_ITER', [
                F('D_AXLELOAD', 15), F('L_AXLELOAD', 15), F('Q_FRONT', 1),
                ITER('N_ITER(k)', [F('M_AXLELOADCAT', 7), F('V_AXLELOAD', 7)]),
            ]),
        ]),
    ],
    (52, 'track2train'): [
        F('Q_TRACKINIT', 1),
        IF('Q_TRACKINIT', 1, [F('D_TRACKINIT', 15)], [
            F('D_PBD', 15), F('Q_GDIR', 1), F('G_PBDSR', 8), F('Q_PBDSR', 1),
            F('D_PBDSR', 15), F('L_PBDSR', 15),
            ITER('N_ITER', [
                F('D_PBD', 15), F('Q_GDIR', 1), F('G_PBDSR', 8), F('Q_PBDSR', 1),
                F('D_PBDSR', 15), F('L_PBDSR', 15),
            ]),
        ]),
    ],
    (65, 'track2train'): [
        F('NID_TSR', 8), F('D_TSR', 15), F('L_TSR', 15), F('Q_FRONT', 1), F('V_TSR', 7),
    ],
    (66, 'track2train'): [
        F('NID_TSR', 8),
    ],
    (68, 'track2train'): [
        F('Q_TRACKINIT', 1),
        IF('Q_TRACKINIT', 1, [F('D_TRACKINIT', 15)], [
            F('D_TRACKCOND', 15), F('L_TRACKCOND', 15), F('M_TRACKCOND', 4),
            ITER('N_ITER', [
                F('D_TRACKCOND', 15), F('L_TRACKCOND', 15), F('M_TRACKCOND', 4),
            ]),
        ]),
    ],
    (69, 'track2train'): [
        F('Q_TRACKINIT', 1),
        IF('Q_TRACKINIT', 1, [F('D_TRACKINIT', 15)], [
            F('D_TRACKCOND', 15), F('L_TRACKCOND', 15), F('M_PLATFORM', 4), F('Q_PLATFORM', 2),
            ITER('N_ITER', [
                F('D_TRACKCOND', 15), F('L_TRACKCOND', 15), F('M_PLATFORM', 4), F('Q_PLATFORM', 2),
            ]),
        ]),
    ],
    (70, 'track2train'): [
        F('Q_TRACKINIT', 1),
        IF('Q_TRACKINIT', 1, [F('D_TRACKINIT', 15)], [
            F('D_SUITABILITY', 15), F('Q_SUITABILITY', 2),
            F('M_LINEGAUGE', 8, ('eq', 'Q_SUITABILITY', 0)),
            F('M_AXLELOADCAT', 7, ('eq', 'Q_SUITABILITY', 1)),
            F('M_VOLTAGE', 4, ('eq', 'Q_SUITABILITY', 2)),
            F('NID_CTRACTION', 10, ('and', [
                ('eq', 'Q_SUITABILITY', 2), ('ne', 'M_VOLTAGE', 0),
            ])),
            ITER('N_ITER', [
                F('D_SUITABILITY', 15), F('Q_SUITABILITY', 2),
                F('M_LINEGAUGE', 8, ('eq', 'Q_SUITABILITY', 0)),
                F('M_AXLELOADCAT', 7, ('eq', 'Q_SUITABILITY', 1)),
                F('M_VOLTAGE', 4, ('eq', 'Q_SUITABILITY', 2)),
                F('NID_CTRACTION', 10, ('and', [
                    ('eq', 'Q_SUITABILITY', 2), ('ne', 'M_VOLTAGE', 0),
                ])),
            ]),
        ]),
    ],
    (71, 'track2train'): [
        F('D_ADHESION', 15), F('L_ADHESION', 15), F('M_ADHESION', 1),
    ],
    (80, 'track2train'): [
        F('D_MAMODE', 15), F('M_MAMODE', 2), F('V_MAMODE', 7),
        F('L_MAMODE', 15), F('L_ACKMAMODE', 15), F('Q_MAMODE', 1),
        ITER('N_ITER', [
            F('D_MAMODE', 15), F('M_MAMODE', 2), F('V_MAMODE', 7),
            F('L_MAMODE', 15), F('L_ACKMAMODE', 15), F('Q_MAMODE', 1),
        ]),
    ],
    (88, 'track2train'): [
        F('NID_LX', 8), F('D_LX', 15), F('L_LX', 15), F('Q_LXSTATUS', 1),
        IF('Q_LXSTATUS', 1, [
            F('V_LX', 7),
            F('Q_STOPLX', 1),
            F('L_STOPLX', 15, ('eq', 'Q_STOPLX', 1)),
        ]),
    ],
    # ---------------- train to track ----------------
    (2, 'train2track'): [
        F('M_VERSION', 7),
        ITER('N_ITER', [F('M_VERSION', 7)]),
    ],
    (5, 'train2track'): [
        F('NID_OPERATIONAL', 32),
    ],
    (11, 'train2track'): [
        F('NC_CDTRAIN', 4), F('NC_TRAIN', 15), F('L_TRAIN', 12), F('V_MAXTRAIN', 7),
        F('M_LOADINGGAUGE', 8), F('M_AXLELOADCAT', 7), F('M_AIRTIGHT', 2), F('N_AXLE', 10),
        ITER('N_ITER', [
            F('M_VOLTAGE', 4),
            F('NID_CTRACTION', 10, ('ne', 'M_VOLTAGE', 0)),
        ]),
        ITER('N_ITER', [F('NID_NTC', 8)]),
    ],
}
