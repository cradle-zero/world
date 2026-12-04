//! Template Reflex v2 brain: pure-integer foraging using wrapping arithmetic and the 8-slot
//! host-persisted scratchpad.
#![no_std]

const CENTER_XY: i64 = 32;
const REPAIR_CHASSIS_BPS: i64 = 7_500;
const REPAIR_RESERVE_UJ: i64 = 12_000_000;
const HARVEST_MIN_FLUX_UJ: i64 = 1_500;

const SLOT_TARGET_X: i32 = 0;
const SLOT_TARGET_Y: i32 = 1;
const SLOT_TICKS_ON_TARGET: i32 = 2;

#[inline]
fn step_toward(ax: i64, ay: i64, tx: i64, ty: i64) -> i64 {
    let dx = tx.wrapping_sub(ax);
    let dy = ty.wrapping_sub(ay);
    let step_x = if dx > 0 {
        1
    } else if dx < 0 {
        -1
    } else {
        0
    };
    let step_y = if dy > 0 {
        1
    } else if dy < 0 {
        -1
    } else {
        0
    };

    let primary = if dx.abs() >= dy.abs() {
        (step_x, 0)
    } else {
        (0, step_y)
    };
    let secondary = if dx.abs() >= dy.abs() {
        (0, step_y)
    } else {
        (step_x, 0)
    };

    let candidates: [(i32, i32); 4] = [primary, secondary, (1, 0), (0, 1)];

    let mut i: usize = 0;
    while i < candidates.len() {
        let (cdx, cdy) = candidates[i];
        if (cdx != 0 || cdy != 0) && cz_abi_v2::cell(cdx, cdy, cz_abi_v2::CELL_IS_BARRIER) == 0 {
            return cz_abi_v2::act_move_xy(
                ax.wrapping_add(i64::from(cdx)),
                ay.wrapping_add(i64::from(cdy)),
            );
        }
        i += 1;
    }
    cz_abi_v2::act_sense(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn cz_decide() -> i64 {
    let reserve_uj = cz_abi_v2::vital(cz_abi_v2::VITAL_RESERVE_UJ);
    let chassis_bps = cz_abi_v2::vital(cz_abi_v2::VITAL_CHASSIS_BPS);
    let ax = cz_abi_v2::vital(cz_abi_v2::VITAL_X);
    let ay = cz_abi_v2::vital(cz_abi_v2::VITAL_Y);
    let mass = cz_abi_v2::vital(cz_abi_v2::VITAL_MASS);
    let in_warm = cz_abi_v2::vital(cz_abi_v2::VITAL_IN_WARM_RING);

    if chassis_bps < REPAIR_CHASSIS_BPS && mass > 0 && reserve_uj > REPAIR_RESERVE_UJ {
        return cz_abi_v2::act_repair();
    }
    if in_warm == 0 && chassis_bps < 5_000 {
        return step_toward(ax, ay, CENTER_XY, CENTER_XY);
    }

    let here_flux = cz_abi_v2::cell(0, 0, cz_abi_v2::CELL_FLUX_UJ);
    if here_flux >= HARVEST_MIN_FLUX_UJ {
        let ticks = cz_abi_v2::scratch_read(SLOT_TICKS_ON_TARGET).wrapping_add(1);
        cz_abi_v2::scratch_write(SLOT_TICKS_ON_TARGET, ticks);
        return cz_abi_v2::act_harvest();
    }

    let mut best_score: i64 = i64::MIN;
    let mut best_x = CENTER_XY;
    let mut best_y = CENTER_XY;

    let mut vi: i32 = 0;
    while vi < 3 {
        let vx = cz_abi_v2::radar(cz_abi_v2::RADAR_VENT, vi, cz_abi_v2::VENT_X);
        let vy = cz_abi_v2::radar(cz_abi_v2::RADAR_VENT, vi, cz_abi_v2::VENT_Y);
        let vflux = cz_abi_v2::radar(cz_abi_v2::RADAR_VENT, vi, cz_abi_v2::VENT_FLUX_UJ);
        let crowd = cz_abi_v2::radar(cz_abi_v2::RADAR_VENT, vi, cz_abi_v2::VENT_CROWD);
        if vx >= 0 && vy >= 0 {
            let dist = ax
                .wrapping_sub(vx)
                .abs()
                .wrapping_add(ay.wrapping_sub(vy).abs());
            let clamped_flux = if vflux > 200_000 { 200_000 } else { vflux };
            let crowd_pen = crowd.wrapping_mul(2_500);
            let dist_pen = dist.wrapping_mul(1_200);
            let score = clamped_flux.wrapping_sub(crowd_pen).wrapping_sub(dist_pen);
            if score > best_score {
                best_score = score;
                best_x = vx;
                best_y = vy;
            }
        }
        vi += 1;
    }

    let prev_x = cz_abi_v2::scratch_read(SLOT_TARGET_X);
    let prev_y = cz_abi_v2::scratch_read(SLOT_TARGET_Y);
    if prev_x != best_x || prev_y != best_y {
        cz_abi_v2::scratch_write(SLOT_TARGET_X, best_x);
        cz_abi_v2::scratch_write(SLOT_TARGET_Y, best_y);
        cz_abi_v2::scratch_write(SLOT_TICKS_ON_TARGET, 0);
    }

    if ax == best_x && ay == best_y {
        return cz_abi_v2::act_harvest();
    }
    step_toward(ax, ay, best_x, best_y)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}
