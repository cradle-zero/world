//! Reflex Cortex ABI v2 (`cz_v2`): pure read-only integer sensor imports, bounded host-persisted
//! scratchpad (`[i64; 8]`), and bit-packed atomic `EngineAction` encoders. Strictly additive and
//! disjoint from `cz_v1`.
#![no_std]

#[link(wasm_import_module = "cz_v2")]
unsafe extern "C" {
    fn cz_v2_vital(field: i32) -> i64;
    fn cz_v2_radar(kind: i32, index: i32, field: i32) -> i64;
    fn cz_v2_cell(dx: i32, dy: i32, field: i32) -> i64;
    fn cz_v2_scratch_read(slot: i32) -> i64;
    fn cz_v2_scratch_write(slot: i32, value: i64) -> i32;
}

/// Number of host-persisted `i64` scratchpad slots per auton (`0..8`).
pub const SCRATCHPAD_SLOTS: i32 = 8;

/// Vital field IDs accepted by [`vital`].
pub const VITAL_RESERVE_UJ: i32 = 0;
pub const VITAL_CHASSIS_BPS: i32 = 1;
pub const VITAL_X: i32 = 2;
pub const VITAL_Y: i32 = 3;
pub const VITAL_MASS: i32 = 4;
pub const VITAL_CONDUCTOR: i32 = 5;
pub const VITAL_CATALYST: i32 = 6;
pub const VITAL_WARMTH_RADIUS: i32 = 7;
pub const VITAL_TICK_MOD_180: i32 = 8;
pub const VITAL_STORM_TICKS: i32 = 9;
pub const VITAL_ROYALTY_DELTA_UJ: i32 = 10;
pub const VITAL_AUTON_ID: i32 = 11;
pub const VITAL_SOLAR_OUTPUT_UJ: i32 = 12;
pub const VITAL_IN_WARM_RING: i32 = 13;
pub const VITAL_LAST_BEACON_CODE: i32 = 14;
pub const VITAL_LAST_BEACON_AGE: i32 = 15;

/// Radar kind IDs accepted by [`radar`].
pub const RADAR_VENT: i32 = 0;
pub const RADAR_MATTER: i32 = 1;
pub const RADAR_PEER: i32 = 2;
pub const RADAR_STRUCTURE: i32 = 3;
pub const RADAR_CORPSE: i32 = 4;
pub const RADAR_BEACON: i32 = 5;

/// Vent radar field IDs (`kind = RADAR_VENT`, `index = 0..3`).
pub const VENT_X: i32 = 0;
pub const VENT_Y: i32 = 1;
pub const VENT_FLUX_UJ: i32 = 2;
pub const VENT_SURGE_TICKS: i32 = 3;
pub const VENT_CROWD: i32 = 4;
pub const VENT_ANGLE_IDX: i32 = 5;
pub const VENT_DIRECTION: i32 = 6;
pub const VENT_RADIUS: i32 = 7;

/// Matter radar index IDs (`kind = RADAR_MATTER`).
pub const MATTER_KIND_MASS: i32 = 0;
pub const MATTER_KIND_CONDUCTOR: i32 = 1;
pub const MATTER_KIND_CATALYST: i32 = 2;

/// Matter radar field IDs (`kind = RADAR_MATTER`, `index = 0..3`).
pub const MATTER_X: i32 = 0;
pub const MATTER_Y: i32 = 1;
pub const MATTER_AMOUNT: i32 = 2;
pub const MATTER_DIST: i32 = 3;

/// Peer radar field IDs (`kind = RADAR_PEER`, `index = 0..8`).
pub const PEER_ID: i32 = 0;
pub const PEER_X: i32 = 1;
pub const PEER_Y: i32 = 2;
pub const PEER_RESERVE_UJ: i32 = 3;
pub const PEER_CHASSIS_BPS: i32 = 4;
pub const PEER_DIST: i32 = 5;

/// Structure kind constants returned by radar/cell queries and accepted by [`act_build`].
pub const STRUCT_CONDUIT: u64 = 0;
pub const STRUCT_CAPACITOR: u64 = 1;
pub const STRUCT_BARRIER: u64 = 2;
pub const STRUCT_BEACON: u64 = 3;

/// Structure radar field IDs (`kind = RADAR_STRUCTURE`, `index = 0..8`).
pub const STRUCT_KIND: i32 = 0;
pub const STRUCT_X: i32 = 1;
pub const STRUCT_Y: i32 = 2;
pub const STRUCT_OWNER_ID: i32 = 3;
pub const STRUCT_STORED_UJ: i32 = 4;

/// Corpse radar field IDs (`kind = RADAR_CORPSE`, `index = 0..4`).
pub const CORPSE_CELL: i32 = 0;
pub const CORPSE_X: i32 = 1;
pub const CORPSE_Y: i32 = 2;
pub const CORPSE_STORED_UJ: i32 = 3;
pub const CORPSE_MATTER: i32 = 4;

/// Beacon radar field IDs (`kind = RADAR_BEACON`, `index = 0..4`).
pub const BEACON_CODE: i32 = 0;
pub const BEACON_X: i32 = 1;
pub const BEACON_Y: i32 = 2;
pub const BEACON_AGE_TICKS: i32 = 3;

/// Local 3x3 cell field IDs (`dx`, `dy` in `-1..=1`).
pub const CELL_FLUX_UJ: i32 = 0;
pub const CELL_MASS: i32 = 1;
pub const CELL_CONDUCTOR: i32 = 2;
pub const CELL_CATALYST: i32 = 3;
pub const CELL_IS_BARRIER: i32 = 4;
pub const CELL_STRUCT_KIND: i32 = 5;
pub const CELL_OCCUPIED: i32 = 6;

/// Bit-packed `cz_decide() -> i64` action opcodes.
pub const OP_SENSE: u64 = 0;
pub const OP_MOVE: u64 = 1;
pub const OP_HARVEST: u64 = 2;
pub const OP_REPAIR: u64 = 3;
pub const OP_BUILD: u64 = 4;
pub const OP_EMIT_BEACON: u64 = 5;
pub const OP_SIPHON: u64 = 6;
pub const OP_STRIKE: u64 = 7;
pub const OP_TRANSFER_JOULES: u64 = 8;
pub const OP_LOOT_CORPSE: u64 = 9;

/// Reads one auton vital or environment field (`0..=15`). Out-of-range fields return `0`.
#[inline]
#[must_use]
pub fn vital(field: i32) -> i64 {
    // SAFETY: host call with integer argument only; the host validates every index.
    unsafe { cz_v2_vital(field) }
}

/// Reads one radar field by `(kind, index, field)`. Out-of-range queries return `-1`.
#[inline]
#[must_use]
pub fn radar(kind: i32, index: i32, field: i32) -> i64 {
    // SAFETY: host call with integer arguments only; the host validates every index.
    unsafe { cz_v2_radar(kind, index, field) }
}

/// Reads one local 3x3 cell field by `(dx, dy, field)` for `dx`, `dy` in `-1..=1`.
/// Out-of-range queries return `-1`.
#[inline]
#[must_use]
pub fn cell(dx: i32, dy: i32, field: i32) -> i64 {
    // SAFETY: host call with integer arguments only; the host validates every coordinate.
    unsafe { cz_v2_cell(dx, dy, field) }
}

/// Reads one slot from the host-persisted 8-slot `i64` scratchpad (`0..=7`).
/// Out-of-range slots return `0`.
#[inline]
#[must_use]
pub fn scratch_read(slot: i32) -> i64 {
    // SAFETY: host call with integer argument only; the host validates slot bounds.
    unsafe { cz_v2_scratch_read(slot) }
}

/// Writes one slot in the host-persisted 8-slot `i64` scratchpad (`0..=7`).
/// Returns `true` if written, `false` if out of range.
#[inline]
pub fn scratch_write(slot: i32, value: i64) -> bool {
    // SAFETY: host call with integer arguments only; the host validates slot bounds.
    unsafe { cz_v2_scratch_write(slot, value) == 1 }
}

/// Packs `(opcode, arg0, arg1)` into a non-negative `cz_decide() -> i64` return word:
/// `bits[0..4] = opcode`, `bits[4..32] = arg0 (u28)`, `bits[32..63] = arg1 (u31)`.
#[inline]
#[must_use]
pub const fn pack_action(opcode: u64, arg0: u64, arg1: u64) -> i64 {
    ((opcode & 0xF) | ((arg0 & 0x0FFF_FFFF) << 4) | ((arg1 & 0x7FFF_FFFF) << 32)) as i64
}

/// Encodes a passive `Sense` action on `sensor_channel`.
#[inline]
#[must_use]
pub const fn act_sense(sensor_channel: u8) -> i64 {
    pack_action(OP_SENSE, sensor_channel as u64, 0)
}

/// Encodes a `Move` action to linear `cell_index` (`0..=4095`).
#[inline]
#[must_use]
pub const fn act_move(cell_index: u64) -> i64 {
    pack_action(OP_MOVE, cell_index, 0)
}

/// Encodes a `Move` action to clamped interior coordinates `(x, y)` in `1..=62`.
#[inline]
#[must_use]
pub const fn act_move_xy(x: i64, y: i64) -> i64 {
    let cx = if x < 1 {
        1
    } else if x > 62 {
        62
    } else {
        x
    };
    let cy = if y < 1 {
        1
    } else if y > 62 {
        62
    } else {
        y
    };
    let idx = (cy.wrapping_mul(64).wrapping_add(cx)) as u64;
    pack_action(OP_MOVE, idx, 0)
}

/// Encodes a `Harvest` action on the current cell.
#[inline]
#[must_use]
pub const fn act_harvest() -> i64 {
    pack_action(OP_HARVEST, 0, 0)
}

/// Encodes a `Repair` action.
#[inline]
#[must_use]
pub const fn act_repair() -> i64 {
    pack_action(OP_REPAIR, 0, 0)
}

/// Encodes a `Build` action of `build_kind` (`0..=3`) on `cell_index` (`0..=4095`).
#[inline]
#[must_use]
pub const fn act_build(build_kind: u64, cell_index: u64) -> i64 {
    pack_action(OP_BUILD, build_kind, cell_index)
}

/// Encodes an `EmitBeacon` action with numeric `beacon_code`.
#[inline]
#[must_use]
pub const fn act_emit_beacon(beacon_code: u16) -> i64 {
    pack_action(OP_EMIT_BEACON, beacon_code as u64, 0)
}

/// Encodes a `Siphon` action targeting `target_auton_id`.
#[inline]
#[must_use]
pub const fn act_siphon(target_auton_id: u64) -> i64 {
    pack_action(OP_SIPHON, target_auton_id, 0)
}

/// Encodes a `Strike` action targeting `target_auton_id`.
#[inline]
#[must_use]
pub const fn act_strike(target_auton_id: u64) -> i64 {
    pack_action(OP_STRIKE, target_auton_id, 0)
}

/// Encodes a `TransferJoules` action to `recipient_auton_id` with `amount_mj` millijoules
/// (`0` selects the engine's default transfer unit).
#[inline]
#[must_use]
pub const fn act_transfer_joules(recipient_auton_id: u64, amount_mj: u64) -> i64 {
    pack_action(OP_TRANSFER_JOULES, recipient_auton_id, amount_mj)
}

/// Encodes a `LootCorpse` action targeting `cell_index` (`0..=4095`).
#[inline]
#[must_use]
pub const fn act_loot_corpse(cell_index: u64) -> i64 {
    pack_action(OP_LOOT_CORPSE, cell_index, 0)
}
