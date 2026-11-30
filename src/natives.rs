use std::collections::HashMap;
use std::thread;

use crate::pe::{ExceptionEntry, PeImage};

#[derive(Clone, Debug)]
pub struct NativeHandler {
    pub hash: u64,
    pub handler_rva: u32,
    pub id_mov_rva: u32,
    pub name: Option<&'static str>,
}

const PROLOGUE_WINDOW: usize = 64;
const ID_WINDOW: usize = 40;

/// Checks if the function starting at `rva` begins with RAGE's self-identifying native preamble:
/// `cmp dword ptr [rcx + 0x10], 0` (`83 79 10 00`), followed immediately or after a 3-byte `mov`
/// by `js rel8` (`78`) or `js rel32` (`0F 88`), and at the target loads the 64-bit native hash via
/// `movabs reg, imm64` (`48|49 B8..BF <imm64>`).
fn decode_handler(pe: &PeImage<'_>, rva: u32) -> Option<(u64, u32)> {
    let b = pe.slice_rva(rva, PROLOGUE_WINDOW + 4 + 3 + 6)?;
    let i = b[..PROLOGUE_WINDOW + 4]
        .windows(4)
        .position(|w| w == [0x83, 0x79, 0x10, 0x00])?;
    let j = i + 4;
    let mut target = None;
    for k in [j, j + 3] {
        if b[k] == 0x78 {
            target = Some(rva as i64 + k as i64 + 2 + b[k + 1] as i8 as i64);
            break;
        }
        if b[k] == 0x0F && b[k + 1] == 0x88 {
            let d = i32::from_le_bytes([b[k + 2], b[k + 3], b[k + 4], b[k + 5]]);
            target = Some(rva as i64 + k as i64 + 6 + d as i64);
            break;
        }
    }
    let t = u32::try_from(target?).ok()?;
    let c = pe.slice_rva(t, ID_WINDOW + 10)?;
    (0..ID_WINDOW).find_map(|m| {
        let ok = matches!(c[m], 0x48 | 0x49) && (0xB8..=0xBF).contains(&c[m + 1]);
        ok.then(|| {
            let hash = u64::from_le_bytes(c[m + 2..m + 10].try_into().unwrap());
            (hash, t + m as u32)
        })
    })
}

/// Extracts all unique script native command handlers from `.pdata` in parallel across all CPU cores.
pub fn extract_all(pe: &PeImage<'_>, pdata: &[ExceptionEntry], code_end: u32) -> Vec<NativeHandler> {
    if pdata.is_empty() {
        return Vec::new();
    }
    let names = known_native_names();
    let threads = thread::available_parallelism().map_or(8, |n| n.get()).max(1);
    let chunk_len = (pdata.len() / threads).max(256);

    let parts: Vec<Vec<(u64, u32, u32)>> = thread::scope(|scope| {
        let mut handles = Vec::new();
        for chunk in pdata.chunks(chunk_len) {
            handles.push(scope.spawn(move || {
                let mut local = Vec::new();
                for e in chunk {
                    if e.begin_rva == 0 || e.begin_rva >= code_end {
                        continue;
                    }
                    if let Some((hash, id_mov_rva)) = decode_handler(pe, e.begin_rva) {
                        local.push((hash, e.begin_rva, id_mov_rva));
                    }
                }
                local
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let mut all: Vec<(u64, u32, u32)> = parts.into_iter().flatten().collect();
    all.sort_unstable_by_key(|&(h, r, _)| (h, r));

    // Deduplicate identical (hash, rva) and drop hashes mapped to two distinct handler addresses.
    let mut out = Vec::with_capacity(all.len());
    let mut i = 0;
    while i < all.len() {
        let mut j = i + 1;
        while j < all.len() && all[j].0 == all[i].0 {
            j += 1;
        }
        let ambiguous = all[i..j].iter().any(|e| e.1 != all[i].1);
        if !ambiguous {
            let (hash, handler_rva, id_mov_rva) = all[i];
            out.push(NativeHandler {
                hash,
                handler_rva,
                id_mov_rva,
                name: names.get(&hash).copied(),
            });
        }
        i = j;
    }
    out
}

pub fn known_native_names() -> HashMap<u64, &'static str> {
    const TABLE: &[(u64, &str)] = &[
        (0x582C0998B0981713, "GET_GAME_TIMER"),
        (0xEB31C3C7A18DFDD6, "GET_FRAME_TIME"),
        (0x6471F11FF69D8A77, "PLAYER_PED_ID"),
        (0x6C660BB25792A0F9, "GET_ENTITY_COORDS"),
        (0x158C3F087DC97878, "GET_ENTITY_HEALTH"),
        (0x3D4E6E6637D30DF7, "GET_CLOCK_HOURS"),
        (0x47DC2440B1E9DDCE, "GET_CLOCK_MINUTES"),
        (0x04D21127C5AD3A60, "SET_CLOCK_TIME"),
        (0xD21824F5CAB09D98, "IS_MODEL_A_VEHICLE"),
        (0x292E82253C0F6216, "IS_MODEL_A_PED"),
        (0xF848F103C6D37271, "IS_MODEL_VALID"),
        (0x4449261FC4102397, "VDIST"),
        (0x4696A1E656B0C1F5, "GET_PLAYER_VEHICLE"),
        (0x5CE1AA79C886F927, "START_SHAPE_TEST_LOS_PROBE_SYNC"),
        (0xAEF704E212175383, "GET_SHAPE_TEST_RESULT"),
        (0xCCC0F63B0EA170A2, "APPLY_FORCE_TO_ENTITY"),
        (0x0F1DF8CF8EFCEE52, "ACTIVATE_PHYSICS"),
        (0xE2618458F20896D4, "SET_ENTITY_ALPHA"),
        (0xB050D415E44AFE9D, "GET_ENTITY_ALPHA"),
        (0xB88626548BB4610B, "RESET_ENTITY_ALPHA"),
        (0x5D9D3FC0230C96F5, "GET_WATER_HEIGHT"),
        (0x742054EA53D89812, "SET_ENTITY_HEALTH"),
        (0x17CDB10CB8FF5BE9, "GET_PED_MAX_HEALTH"),
        (0xB0CBE62C0A09C873, "SET_PED_MAX_HEALTH"),
        (0x74639FCA8E43717C, "RESURRECT_PED"),
        (0x29C0E72B968EA831, "APPLY_DAMAGE_TO_PED"),
        (0x7B4746AD264EF619, "GET_PED_DEATH_STATE"),
        (0x376D4AEC811ACEE7, "GET_PED_CONFIG_FLAG"),
        (0x40BE3B9CE6EC01B3, "SET_PED_CONFIG_FLAG"),
        (0xF86A1FE660886B8C, "SET_PED_COMBAT_ATTRIBUTES"),
        (0xE2B62149851047A3, "SET_PED_ACCURACY"),
        (0x3E81CFC1C0233E07, "SET_PED_DAMAGE_TYPE_MULTIPLIER"),
        (0x8F49AC9944BF22DD, "VEHICLE_SEAT_OCCUPANT"),
        (0x355B131B1FAD3E4E, "IS_VEHICLE_SEAT_FREE"),
        (0xEA19D1F9563AA0E3, "GET_VEHICLE_MAX_PASSENGERS"),
        (0x3465D18749B305EB, "SET_VEHICLE_ENGINE_ON"),
        (0xD33613CFE552CF8A, "IS_VEHICLE_ENGINE_ON"),
        (0xA89B909E4BE89767, "GET_INTERIOR_FROM_ENTITY"),
        (0xFF803F19DF75E777, "REMOVE_WEAPON_FROM_PED"),
        (0xAB6883F352096D4D, "SET_CURRENT_PED_WEAPON"),
        (0x465FE2ABC5781BB4, "GET_CURRENT_PED_WEAPON"),
        (0xF5C1568E3496F097, "IS_PED_ARMED"),
        (0xDE0AE69BB7DC0EC5, "GET_AMMO_IN_PED_WEAPON"),
        (0x767F0AE99870FF7A, "GET_AMMO_IN_CLIP"),
        (0x29A34B68232D56CB, "SET_AMMO_IN_CLIP"),
        (0xBAC7810A17F0FD26, "FILL_CLIP"),
        (0xA9A929595062E985, "GET_PED_AMMO_TYPE_FROM_WEAPON"),
        (0xEE189281A02E1E0F, "SET_PED_AMMO_BY_TYPE"),
        (0x85DF36CC23E9EDD3, "GET_MAX_AMMO"),
        (0x1ACCEB7BC3D619F5, "DROP_PED_WEAPON"),
        (0x6A8DA5B50C5DE432, "IS_CONTROL_PRESSED"),
        (0x0C7788229B711C18, "IS_CONTROL_RELEASED"),
        (0xE224B6D0A7FBE8EF, "IS_CONTROL_JUST_PRESSED"),
        (0x62C7BE19AF06BFDA, "IS_CONTROL_JUST_RELEASED"),
        (0xACD84A9C13C36472, "GET_CONTROL_NORMAL"),
        (0x13ADF63AA47B2F63, "GET_CONTROL_UNBOUND_NORMAL"),
        (0x9792D3D826A18617, "GET_CONTROL_VALUE"),
        (0xF863094301664992, "DISABLE_CONTROL_ACTION"),
        (0xA29B3EAACAEDDFDA, "ENABLE_CONTROL_ACTION"),
        (0x0AB768C90340657C, "CHANGE_PLAYER_PED"),
        (0xEC4B37BE93C4B292, "SET_PED_CAN_RAGDOLL"),
        (0x8B353295CA526C73, "MODIFY_VEHICLE_TOP_SPEED"),
        (0xAB0EAE71BC5183FC, "SET_VEHICLE_DIRT_LEVEL"),
        (0x187C68171888220C, "GET_VEHICLE_DOOR_COUNT"),
        (0x098A5D55219FEBD4, "GET_VEHICLE_DOOR_ANGLE_RATIO"),
        (0x3FFEBA819F9FD60A, "GET_VEHICLE_WHEEL_COUNT"),
        (0xDF6B189FEBC2F881, "SET_TIMECYCLE_MODIFIER"),
        (0x3AB3C0C80248B363, "SET_TIMECYCLE_MODIFIER_STRENGTH"),
        (0x29CB6E04F1C0B50D, "CLEAR_TIMECYCLE_MODIFIER"),
        (0x6C1D4C2C58FAC6BD, "GET_TIMECYCLE_MODIFIER_INDEX"),
        (0x3ABB7F5A20D02869, "GET_CLOCK_DAY_OF_MONTH"),
        (0x804CFF89B22FD2B3, "GET_CLOCK_DAY_OF_WEEK"),
        (0x86154E53D2BB1703, "GET_CLOCK_MONTH"),
        (0x73B5B7451EC9235D, "GET_CLOCK_YEAR"),
        (0x9D4A0F7F49EFE541, "GET_CLOCK_SECONDS"),
        (0xA9D6BE1DFD52CF6D, "SET_CLOCK_DATE"),
        (0x88FE2CC95483DAE3, "ADD_TO_CLOCK_TIME"),
        (0xB7253097FB1124C7, "SET_MILLISECONDS_PER_GAME_MINUTE"),
        (0xD20E6BAF34F4CF18, "RESET_MILLISECONDS_PER_GAME_MINUTE"),
        (0x01F6A4A5A6E8B0E5, "SET_WEATHER_TYPE"),
        (0xB271E5BC174BBA1F, "SET_WEATHER_TYPE_OVERTIME"),
        (0x5E2192A205C1C357, "SET_CURR_WEATHER_STATE"),
        (0xCBD0EB0DF539864D, "GET_CURR_WEATHER_STATE"),
        (0xA0A82DD5D52BBF6E, "SET_RAIN_LEVEL"),
        (0xA117AF47CF2C2E11, "CLEAR_RAIN_LEVEL"),
        (0x6A9F030D8D984D25, "SET_SNOW_LEVEL"),
        (0x3A56D3FE817FF82F, "CLEAR_SNOW_LEVEL"),
        (0xC5985661AC45DA60, "ADD_EXPLOSION"),
        (0x27D3446F29D227B9, "IS_EXPLOSION_IN_SPHERE"),
        (0xFA3FF61B2CBDA50C, "SET_RANDOM_VEHICLE_DENSITY"),
        (0xE0650B81A99AC517, "SET_PARKED_VEHICLE_DENSITY"),
        (0x3210EACB106ACAB4, "RESET_RANDOM_VEHICLE_DENSITY"),
        (0xEDDCDDDD92A5C845, "RESET_PARKED_VEHICLE_DENSITY"),
        (0xAEF05F7FC9624A4D, "FORCE_LIGHTNING_FLASH"),
        (0xABBC7BD3B2060572, "GET_INTERIOR_FROM_NAME"),
        (0xC3D4FD797BAE1782, "GET_INTERIOR_LOCATION_AND_NAME"),
        (0x2BA240376BEA9F2D, "IS_INTERIOR_READY"),
        (0x26FA619ECE2C18F9, "ACTIVATE_INTERIOR_ENTITY_SET"),
        (0x7A3440DE25F038B4, "DEACTIVATE_INTERIOR_ENTITY_SET"),
        (0xAB6E5C88EE520CAC, "IS_INTERIOR_ENTITY_SET_ACTIVE"),
        (0x3F95236C1750883B, "PLAYER_RADIO_STATION_INDEX"),
        (0x0329D4DB2FC4C2D5, "PLAYER_RADIO_STATION_NAME"),
        (0xFB9357464D7135EA, "RADIO_STATION_NAME"),
        (0xAF1FE2180E9DF134, "UNLOCKED_RADIO_STATION_COUNT"),
        (0x4F4A39ADD16BF546, "LOCK_RADIO_STATION"),
        (0xEE3CB3E2D33ED8E3, "UNLOCK_RADIO_STATION"),
        (0xE368BC003B701E68, "STAT_IS_VALID"),
        (0x37FD10C1898043D5, "STAT_GET_INT"),
        (0x63953AB228519363, "STAT_GET_FLOAT"),
        (0x518C0B70EE4A192D, "STAT_GET_BOOL"),
        (0xC558FB942845F764, "DO_AUTOSAVE"),
        (0xF5B05E48C919637E, "IS_AUTOSAVE_IN_PROGRESS"),
        (0xF3C87E2F9F2FF6B1, "OUTFIT_CREATE"),
        (0x8D7FC24751107432, "OUTFIT_RELEASE"),
        (0xB50C7619AE6B8700, "OUTFIT_CAPTURE_PED"),
        (0x702229C7017811F7, "OUTFIT_ADD_ITEM"),
        (0x015459341C6A1F83, "OUTFIT_REMOVE_ITEM"),
        (0xE06C2F161AC98A65, "OUTFIT_SET_ITEM_VARIANT"),
        (0xAFA09F8BEEEE7FB7, "OUTFIT_REQUEST_ID"),
        (0xFCB8DFE9665755DB, "OUTFIT_REQUEST_IS_LOADED"),
        (0x33E80177B03DA5B6, "PED_APPLY_OUTFIT_REQUEST"),
        (0xD91AA37E72B91618, "PED_STRIP_ITEM"),
        (0xB9548C32BD16DC09, "PED_IS_WEARING"),
        (0xF467A691A6ACDFDF, "GET_GAMEPLAY_CAM_COORD"),
        (0xA7D6A859FDAD2D4A, "GET_GAMEPLAY_CAM_ROT"),
        (0x311391AF095691A5, "GET_GAMEPLAY_CAM_FOV"),
        (0x13D4BE90ACAD1FDA, "GET_FINAL_RENDERED_CAM_COORD"),
        (0x7A22D9359FD97A42, "GET_FINAL_RENDERED_CAM_ROT"),
        (0xE1AF7095FB508868, "GET_FINAL_RENDERED_CAM_FOV"),
        (0x5C1AA3DF0CD60C71, "GET_FINAL_RENDERED_CAM_NEAR_CLIP"),
        (0x8F2AF5909D142522, "GET_FINAL_RENDERED_CAM_FAR_CLIP"),
        (0x46F61F889670BA90, "IS_AIM_CAM_ACTIVE"),
        (0x89B028FBEAC52BA8, "DOES_CAM_EXIST"),
        (0x9EC7FF3778D6A435, "SET_CAM_ACTIVE"),
        (0xE7EF47199C103381, "IS_CAM_ACTIVE"),
        (0x3AC92C60BBEA0759, "IS_CAM_RENDERING"),
        (0x55E842D4A87070E3, "IS_CAM_INTERPOLATING"),
        (0x611B6219061182BE, "SET_CAM_COORD"),
        (0xF52878E69C20597E, "SET_CAM_ROT"),
        (0x77262BD6D89991A6, "SET_CAM_FOV"),
        (0x8D59EC9B56DBFD7D, "SET_CAM_NEAR_CLIP"),
        (0x09CFDEEEA1CD7E84, "SET_CAM_FAR_CLIP"),
        (0x47C2B2F55B844000, "SET_CAM_PARAMS"),
        (0x783E537074EA51D6, "SET_CAM_ACTIVE_WITH_INTERP"),
        (0x904F5A6D023F2080, "ATTACH_CAM_TO_ENTITY"),
        (0xF8B2C59E03D79819, "POINT_CAM_AT_ENTITY"),
        (0x14AA6AA9FA4BE224, "DETACH_CAM"),
        (0xCA838E0E35E4CF5C, "STOP_CAM_POINTING"),
        (0x2FAF2B180658430A, "SHAKE_CAM"),
        (0x8F99EB4F48733B4B, "STOP_CAM_SHAKING"),
        (0x28CDFEA6D114BFD4, "IS_CAM_SHAKING"),
        (0x3AE90DD31506F196, "SHAKE_SCRIPT_GLOBAL"),
        (0xCD53FC8437702511, "STOP_SCRIPT_GLOBAL_SHAKING"),
        (0xAFADFAD6264CE4B9, "SHAKE_GAMEPLAY_CAM"),
        (0x3B5BB7C7A8F1CA0A, "SET_GAMEPLAY_CAM_SHAKE_AMPLITUDE"),
        (0x6F049A061F21BC2D, "STOP_GAMEPLAY_CAM_SHAKING"),
        (0x5F5B241015B3A0B5, "IS_GAMEPLAY_CAM_SHAKING"),
        (0xD560FCBB94ED0EE3, "GET_CAM_COORD"),
        (0xDAB18776640694A8, "GET_CAM_ROT"),
        (0xF594F09F7EFE2CD5, "GET_CAM_FOV"),
        (0xA26E871147659F51, "GET_CAM_FAR_CLIP"),
        (0x70B42CF66AA5122A, "SET_FOCUS_ENTITY"),
        (0x81BF65AC657CD72E, "IS_FOCUS_OVERRIDDEN"),
        (0x7D62226D37F58B53, "SET_PED_RELATIONSHIP_GROUP"),
        (0xAE786617524C0DF9, "SET_PED_DEFAULT_RELATIONSHIP_GROUP"),
        (0xC8A5C85240DA1476, "SET_RELATIONSHIP_BETWEEN_GROUPS"),
        (0x79CD772A880E4147, "GET_SCRIPT_TASK_STATUS"),
        (0x73B08EDD443F0130, "CLEAR_PED_TASKS_EX"),
        (0xA270090D76B26A72, "CLEAR_SCRIPT_TASK"),
        (0xE2890029CD45BC3A, "TASK_NAV_TO_COORD"),
        (0x42DF04CF8F2D2B40, "TASK_NAV_TO_ENTITY"),
        (0x1FBF2ED19E1C9F48, "TASK_FOLLOW_OFFSET"),
        (0x503859E25F493741, "TASK_WANDER"),
        (0x679453DC5EB4A040, "TASK_STAND_STILL"),
        (0x6780E0C26C46C5C8, "TASK_ACHIEVE_HEADING"),
        (0xEEACAC53A52DC2BF, "TASK_TURN_TO_FACE_ENTITY"),
        (0x9202831602BAE8A5, "TASK_FLEE_ENTITY"),
        (0x40B49B1BA7BD7DB7, "TASK_FLEE_COORD"),
        (0xF8453B7B0E991B7B, "TASK_COMBAT_PED"),
        (0x5D642A687E7D4A9E, "TASK_COMBAT_AREA"),
        (0x7C8340831AC2E852, "TASK_ENTER_VEHICLE"),
        (0x4CC61ED63BD62311, "TASK_LEAVE_VEHICLE"),
        (0xC3101D11E6A5114E, "TASK_DRIVE_TO_COORD"),
        (0x62CC82FFB7FEBD6A, "TASK_CRUISE"),
        (0x59FEB2B005D13387, "START_WORLD_FIRE"),
        (0x8A54239508F7D679, "START_WORLD_FIRE_EX"),
        (0x0C1416C020317316, "START_PED_FIRE"),
        (0x9105B6B43CB611E1, "START_PED_FIRE_EX"),
        (0xF572D40E6E37C972, "SET_VEHICLE_TINT_RGB"),
        (0x67AB7A0838693A63, "GET_VEHICLE_PART_STATE"),
        (0xBAF45734DD937C4E, "ADD_VEHICLE_CUSTOM_ITEM"),
        (0xF8D9720AB9633C40, "REMOVE_VEHICLE_CUSTOM_ITEM"),
        (0x0522993D57192214, "IS_VEHICLE_TYRE_BURST"),
        (0x7EBEF0D1E7E88C8D, "SET_VEHICLE_TYRE_BURST"),
        (0xE96DF8FD94B93678, "SET_VEHICLE_TYRE_FIXED"),
        (0xCAEF901A142F5B16, "SET_VEHICLE_TYRES_CAN_BURST"),
        (0x04A118052839F2CC, "GET_VEHICLE_TYRES_CAN_BURST"),
        (0x079CC8ACD422F8FD, "GET_RELATIONSHIP_TIER"),
        (0x3F29BC097139E9E0, "SET_RELATIONSHIP_TIER"),
        (0xD91F18C8268DCF73, "IS_RELATIONSHIP_BROKEN"),
        (0x7FDE211BF54D8DD8, "IS_RELATIONSHIP_LOCKED"),
        (0x6FD083FFCF8D1155, "GET_TEMPERAMENT_TIER"),
        (0xDBC5FD94E329B1B7, "GET_TEMPERAMENT_SCORE"),
        (0x4FA3A918D3A62600, "SET_TEMPERAMENT_SCORE"),
        (0xB99BA0E3611EFFBB, "SET_IRREDEEMABLE_STATE"),
    ];
    let mut m = HashMap::with_capacity(TABLE.len());
    for &(h, name) in TABLE {
        m.insert(h, name);
    }
    m
}
