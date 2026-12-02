//! QuarkOS Multi-Object 2-Pass Shadow-Mapped 3D Benchmark (`demo3d`).
//!
//! Stress-tests FPU/NEON (ARM64) & RV64GC F+D, SMP multi-core scaling, Futex synchronization,
//! and Zero-Copy Per-Window Swapchain SHM bandwidth:
//! - 400x400 viewport (~1,360 triangles): High-poly Torus (1008) + Geodesic Sphere (320) + Ground Plane (32)
//! - Pass 1 (SMP): 256x256 Orthographic Key-Light Shadow Map depth pass
//! - Pass 2 (SMP): Incremental edge rasterizer with Early-Z, 1/z perspective-correct interpolation,
//!   per-pixel Blinn-Phong (32-exp specular, Fresnel rim, Hemisphere ambient, Reinhard tone mapping),
//!   procedural bump/checkerboard texturing, and 2x2 PCF soft shadows with slope-scaled bias.

#![no_std]
#![no_main]

use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{fence, AtomicU32, AtomicUsize, Ordering};
use quark_abi::types::VirtAddr;
use quark_abi::{AreaFlags, PAGE_SIZE_4K};
use quark_ipc::client::Phone;
use quark_ipc::protocol::{
    DISPLAY_CREATE_WINDOW, DISPLAY_GET_SHM, DISPLAY_UPDATE_WINDOW, SERVICE_DISPLAY,
    SWAPCHAIN_HEADER_BYTES, SwapchainShmHeader,
};
use quark_rt::syscall::{
    sys_as_area_create, sys_clock_monotonic_ns, sys_futex_wait, sys_futex_wake,
    sys_sysinfo_get_value, sys_thread_create, sys_thread_exit,
};
use quark_rt::uprintln;

const WIN_X: usize = 40;
const WIN_Y: usize = 120;
const WIN_W: usize = 400;
const WIN_H: usize = 400;
const PIXELS: usize = WIN_W * WIN_H;

const SHADOW_RES: usize = 256;
const SHADOW_PIXELS: usize = SHADOW_RES * SHADOW_RES;

const MAX_WORKERS: usize = 4;

// Torus: 28 * 18 = 504 quads = 1008 tris, 504 verts
const TORUS_U: usize = 28;
const TORUS_V: usize = 18;
const TORUS_VERTS: usize = TORUS_U * TORUS_V;
const TORUS_TRIS: usize = TORUS_U * TORUS_V * 2;

// Geodesic Sphere (level-2 subdivided Icosahedron): 20 * 4 * 4 = 320 tris
const SPHERE_TRIS: usize = 320;
const SPHERE_VERTS: usize = 162;

// Ground grid: 4 * 4 quads = 32 tris, 25 verts
const FLOOR_N: usize = 4;
const FLOOR_VERTS: usize = (FLOOR_N + 1) * (FLOOR_N + 1);
const FLOOR_TRIS: usize = FLOOR_N * FLOOR_N * 2;

const MAX_TRIS: usize = TORUS_TRIS + SPHERE_TRIS + FLOOR_TRIS; // 1360
const MAX_SHADOW_TRIS: usize = TORUS_TRIS + SPHERE_TRIS; // 1328

const MAT_TORUS: u8 = 0;
const MAT_SPHERE: u8 = 1;
const MAT_FLOOR: u8 = 2;

const PI: f32 = core::f32::consts::PI;
const TAU: f32 = core::f32::consts::TAU;
const FRAC_1_TAU: f32 = 1.0 / TAU;

const CAM_X: f32 = 0.0;
const CAM_Y: f32 = 1.15;
const CAM_Z: f32 = -4.45;
const TARGET_Y: f32 = -0.38;

#[inline(always)]
fn sin_reduced(mut x: f32) -> f32 {
    if x > PI * 0.5 {
        x = PI - x;
    } else if x < -PI * 0.5 {
        x = -PI - x;
    }
    let x2 = x * x;
    x * (1.0 - x2 * (1.0 / 6.0 - x2 * (1.0 / 120.0 - x2 * (1.0 / 5040.0))))
}

#[inline(always)]
fn sin_cos_f32(mut x: f32) -> (f32, f32) {
    let cycles = (x * FRAC_1_TAU) as i32;
    x -= (cycles as f32) * TAU;
    if x > PI {
        x -= TAU;
    } else if x < -PI {
        x += TAU;
    }
    let s = sin_reduced(x);
    let mut cx = x + PI * 0.5;
    if cx > PI {
        cx -= TAU;
    }
    let c = sin_reduced(cx);
    (s, c)
}

#[inline(always)]
fn inv_sqrt_f32(x: f32) -> f32 {
    if x <= 1.0e-12 {
        return 0.0;
    }
    let half = 0.5 * x;
    let i = 0x5f37_59dfu32.wrapping_sub(x.to_bits() >> 1);
    let mut y = f32::from_bits(i);
    y *= 1.5 - half * y * y;
    y *= 1.5 - half * y * y;
    y
}

#[derive(Clone, Copy, Default)]
struct Vec3 {
    x: f32,
    y: f32,
    z: f32,
}

impl Vec3 {
    #[inline(always)]
    const fn new(x: f32, y: f32, z: f32) -> Self {
        Self { x, y, z }
    }
    #[inline(always)]
    fn sub(self, o: Self) -> Self {
        Self::new(self.x - o.x, self.y - o.y, self.z - o.z)
    }
    #[inline(always)]
    fn add(self, o: Self) -> Self {
        Self::new(self.x + o.x, self.y + o.y, self.z + o.z)
    }
    #[inline(always)]
    fn scale(self, s: f32) -> Self {
        Self::new(self.x * s, self.y * s, self.z * s)
    }
    #[inline(always)]
    fn dot(self, o: Self) -> f32 {
        self.x * o.x + self.y * o.y + self.z * o.z
    }
    #[inline(always)]
    fn cross(self, o: Self) -> Self {
        Self::new(
            self.y * o.z - self.z * o.y,
            self.z * o.x - self.x * o.z,
            self.x * o.y - self.y * o.x,
        )
    }
    #[inline(always)]
    fn normalize(self) -> Self {
        let inv = inv_sqrt_f32(self.dot(self));
        self.scale(inv)
    }
}

#[derive(Clone, Copy, Default)]
struct ModelVert {
    pos: Vec3,
    nrm: Vec3,
    u: f32,
    v: f32,
}

#[derive(Clone, Copy, Default)]
struct CamVert {
    sx: f32,
    sy: f32,
    inv_z: f32,
    wx_iz: f32,
    wy_iz: f32,
    wz_iz: f32,
    nx_iz: f32,
    ny_iz: f32,
    nz_iz: f32,
    u_iz: f32,
    v_iz: f32,
}

#[derive(Clone, Copy, Default)]
struct CamTri {
    v0: CamVert,
    v1: CamVert,
    v2: CamVert,
    min_x: usize,
    max_x: usize,
    min_y: usize,
    max_y: usize,
    inv_area: f32,
    mat_id: u8,
}

#[derive(Clone, Copy, Default)]
struct ShadowTri {
    x0: f32,
    y0: f32,
    z0: f32,
    x1: f32,
    y1: f32,
    z1: f32,
    x2: f32,
    y2: f32,
    z2: f32,
    min_x: usize,
    max_x: usize,
    min_y: usize,
    max_y: usize,
    inv_area: f32,
}

#[repr(align(64))]
struct SceneData {
    torus_verts: [ModelVert; TORUS_VERTS],
    torus_idx: [[u16; 3]; TORUS_TRIS],
    sphere_verts: [ModelVert; SPHERE_VERTS],
    sphere_idx: [[u16; 3]; SPHERE_TRIS],
    floor_verts: [ModelVert; FLOOR_VERTS],
    floor_idx: [[u16; 3]; FLOOR_TRIS],
}

static mut SCENE: SceneData = SceneData {
    torus_verts: [ModelVert {
        pos: Vec3 { x: 0.0, y: 0.0, z: 0.0 },
        nrm: Vec3 { x: 0.0, y: 1.0, z: 0.0 },
        u: 0.0,
        v: 0.0,
    }; TORUS_VERTS],
    torus_idx: [[0; 3]; TORUS_TRIS],
    sphere_verts: [ModelVert {
        pos: Vec3 { x: 0.0, y: 0.0, z: 0.0 },
        nrm: Vec3 { x: 0.0, y: 1.0, z: 0.0 },
        u: 0.0,
        v: 0.0,
    }; SPHERE_VERTS],
    sphere_idx: [[0; 3]; SPHERE_TRIS],
    floor_verts: [ModelVert {
        pos: Vec3 { x: 0.0, y: 0.0, z: 0.0 },
        nrm: Vec3 { x: 0.0, y: 1.0, z: 0.0 },
        u: 0.0,
        v: 0.0,
    }; FLOOR_VERTS],
    floor_idx: [[0; 3]; FLOOR_TRIS],
};

#[repr(align(64))]
struct FrameRenderState {
    pixel_ptr: *mut u32,
    z_ptr: *mut f32,
    shadow_ptr: *mut f32,
    cam_tri_count: usize,
    shadow_tri_count: usize,
    pass_mode: u32, // 1 = Shadow Pass, 2 = Main Blinn-Phong + PCF2x2 Pass
    frame_idx: u32,
    key_dir: Vec3,
    rim_dir: Vec3,
    // Orthographic light-space projection rows: su = dot(wp, sm_x) + sm_ox, etc.
    sm_x: Vec3,
    sm_ox: f32,
    sm_y: Vec3,
    sm_oy: f32,
    sm_z: Vec3,
    sm_oz: f32,
    cam_tris: [CamTri; MAX_TRIS],
    shadow_tris: [ShadowTri; MAX_SHADOW_TRIS],
}

#[repr(align(64))]
struct PrepScratch {
    torus_wp: [Vec3; TORUS_VERTS],
    torus_cv: [CamVert; TORUS_VERTS],
    sph_wp: [Vec3; SPHERE_VERTS],
    sph_cv: [CamVert; SPHERE_VERTS],
    floor_cv: [CamVert; FLOOR_VERTS],
}

static mut PREP_SCRATCH: PrepScratch = PrepScratch {
    torus_wp: [Vec3 { x: 0.0, y: 0.0, z: 0.0 }; TORUS_VERTS],
    torus_cv: [ZERO_CAM_V; TORUS_VERTS],
    sph_wp: [Vec3 { x: 0.0, y: 0.0, z: 0.0 }; SPHERE_VERTS],
    sph_cv: [ZERO_CAM_V; SPHERE_VERTS],
    floor_cv: [ZERO_CAM_V; FLOOR_VERTS],
};

const ZERO_CAM_V: CamVert = CamVert {
    sx: 0.0,
    sy: 0.0,
    inv_z: 0.0,
    wx_iz: 0.0,
    wy_iz: 0.0,
    wz_iz: 0.0,
    nx_iz: 0.0,
    ny_iz: 0.0,
    nz_iz: 0.0,
    u_iz: 0.0,
    v_iz: 0.0,
};

const ZERO_CAM_TRI: CamTri = CamTri {
    v0: ZERO_CAM_V,
    v1: ZERO_CAM_V,
    v2: ZERO_CAM_V,
    min_x: 0,
    max_x: 0,
    min_y: 0,
    max_y: 0,
    inv_area: 0.0,
    mat_id: 0,
};

const ZERO_SH_TRI: ShadowTri = ShadowTri {
    x0: 0.0,
    y0: 0.0,
    z0: 0.0,
    x1: 0.0,
    y1: 0.0,
    z1: 0.0,
    x2: 0.0,
    y2: 0.0,
    z2: 0.0,
    min_x: 0,
    max_x: 0,
    min_y: 0,
    max_y: 0,
    inv_area: 0.0,
};

static mut RENDER_STATE: FrameRenderState = FrameRenderState {
    pixel_ptr: core::ptr::null_mut(),
    z_ptr: core::ptr::null_mut(),
    shadow_ptr: core::ptr::null_mut(),
    cam_tri_count: 0,
    shadow_tri_count: 0,
    pass_mode: 2,
    frame_idx: 0,
    key_dir: Vec3::new(0.5, 0.7, -0.5),
    rim_dir: Vec3::new(-0.7, 0.25, -0.66),
    sm_x: Vec3::new(1.0, 0.0, 0.0),
    sm_ox: 0.0,
    sm_y: Vec3::new(0.0, 1.0, 0.0),
    sm_oy: 0.0,
    sm_z: Vec3::new(0.0, 0.0, 1.0),
    sm_oz: 0.0,
    cam_tris: [ZERO_CAM_TRI; MAX_TRIS],
    shadow_tris: [ZERO_SH_TRI; MAX_SHADOW_TRIS],
};

static ACTIVE_WORKERS: AtomicUsize = AtomicUsize::new(2);
static NEXT_WORKER_ID: AtomicUsize = AtomicUsize::new(0);
static REQ_SEQ: AtomicU32 = AtomicU32::new(0);
static DONE_REM: AtomicU32 = AtomicU32::new(0);
static DONE_SEQ: AtomicU32 = AtomicU32::new(0);

#[inline(always)]
fn ensure_ccw_winding(p0: Vec3, p1: Vec3, p2: Vec3, nrm: Vec3, i1: u16, i2: u16) -> [u16; 2] {
    if p1.sub(p0).cross(p2.sub(p0)).dot(nrm) >= 0.0 {
        [i1, i2]
    } else {
        [i2, i1]
    }
}

fn build_scene_meshes() {
    // 1. Torus (28x18 = 1008 tris)
    let major_r = 1.02f32;
    let minor_r = 0.37f32;
    // SAFETY: Single-threaded initialization prior to worker creation.
    unsafe {
        let sc = &mut *addr_of_mut!(SCENE);
        for iu in 0..TORUS_U {
            let u_norm = (iu as f32) / (TORUS_U as f32);
            let (su, cu) = sin_cos_f32(u_norm * TAU);
            for iv in 0..TORUS_V {
                let v_norm = (iv as f32) / (TORUS_V as f32);
                let (sv, cv) = sin_cos_f32(v_norm * TAU);
                let ring = major_r + minor_r * cv;
                let idx = iu * TORUS_V + iv;
                sc.torus_verts[idx] = ModelVert {
                    pos: Vec3::new(ring * cu, minor_r * sv, ring * su),
                    nrm: Vec3::new(cv * cu, sv, cv * su).normalize(),
                    u: u_norm * 6.0,
                    v: v_norm * 3.0,
                };
            }
        }
        let mut ti = 0usize;
        for iu in 0..TORUS_U {
            let iu_n = (iu + 1) % TORUS_U;
            for iv in 0..TORUS_V {
                let iv_n = (iv + 1) % TORUS_V;
                let a = (iu * TORUS_V + iv) as u16;
                let b = (iu_n * TORUS_V + iv) as u16;
                let c = (iu_n * TORUS_V + iv_n) as u16;
                let d = (iu * TORUS_V + iv_n) as u16;
                let pa = sc.torus_verts[a as usize].pos;
                let pb = sc.torus_verts[b as usize].pos;
                let pc = sc.torus_verts[c as usize].pos;
                let pd = sc.torus_verts[d as usize].pos;
                let na = sc.torus_verts[a as usize].nrm;
                let [t1b, t1c] = ensure_ccw_winding(pa, pb, pc, na, b, c);
                sc.torus_idx[ti] = [a, t1b, t1c];
                ti += 1;
                let [t2c, t2d] = ensure_ccw_winding(pa, pc, pd, na, c, d);
                sc.torus_idx[ti] = [a, t2c, t2d];
                ti += 1;
            }
        }

        // 2. Geodesic Sphere (level-2 subdivided Icosahedron -> 320 tris, 162 verts)
        let phi = 1.618_034f32;
        let base_raw = [
            Vec3::new(-1.0, phi, 0.0), Vec3::new(1.0, phi, 0.0), Vec3::new(-1.0, -phi, 0.0), Vec3::new(1.0, -phi, 0.0),
            Vec3::new(0.0, -1.0, phi), Vec3::new(0.0, 1.0, phi), Vec3::new(0.0, -1.0, -phi), Vec3::new(0.0, 1.0, -phi),
            Vec3::new(phi, 0.0, -1.0), Vec3::new(phi, 0.0, 1.0), Vec3::new(-phi, 0.0, -1.0), Vec3::new(-phi, 0.0, 1.0),
        ];
        let base_faces: [[usize; 3]; 20] = [
            [0, 11, 5], [0, 5, 1], [0, 1, 7], [0, 7, 10], [0, 10, 11],
            [1, 5, 9], [5, 11, 4], [11, 10, 2], [10, 7, 6], [7, 1, 8],
            [3, 9, 4], [3, 4, 2], [3, 2, 6], [3, 6, 8], [3, 8, 9],
            [4, 9, 5], [2, 4, 11], [6, 2, 10], [8, 6, 7], [9, 8, 1],
        ];
        let mut s_verts = [Vec3::default(); SPHERE_VERTS];
        let mut s_vcount = 0usize;
        for &p in &base_raw {
            s_verts[s_vcount] = p.normalize();
            s_vcount += 1;
        }
        let mut cur_tris = [[0u16; 3]; SPHERE_TRIS];
        let mut cur_cnt = 20usize;
        for (i, f) in base_faces.iter().enumerate() {
            cur_tris[i] = [f[0] as u16, f[1] as u16, f[2] as u16];
        }
        let find_or_mid = |a: u16, b: u16, verts: &mut [Vec3; SPHERE_VERTS], cnt: &mut usize| -> u16 {
            let mid = verts[a as usize].add(verts[b as usize]).normalize();
            for i in 0..*cnt {
                let d = verts[i].sub(mid);
                if d.dot(d) < 1.0e-5 {
                    return i as u16;
                }
            }
            let id = *cnt;
            if id < SPHERE_VERTS {
                verts[id] = mid;
                *cnt += 1;
            }
            id as u16
        };
        for _ in 0..2 {
            let mut next_tris = [[0u16; 3]; SPHERE_TRIS];
            let mut next_cnt = 0usize;
            for ti in 0..cur_cnt {
                let [i0, i1, i2] = cur_tris[ti];
                let m01 = find_or_mid(i0, i1, &mut s_verts, &mut s_vcount);
                let m12 = find_or_mid(i1, i2, &mut s_verts, &mut s_vcount);
                let m20 = find_or_mid(i2, i0, &mut s_verts, &mut s_vcount);
                next_tris[next_cnt] = [i0, m01, m20];
                next_tris[next_cnt + 1] = [i1, m12, m01];
                next_tris[next_cnt + 2] = [i2, m20, m12];
                next_tris[next_cnt + 3] = [m01, m12, m20];
                next_cnt += 4;
            }
            cur_tris = next_tris;
            cur_cnt = next_cnt;
        }
        let sr = 0.36f32;
        for i in 0..SPHERE_VERTS {
            let n = s_verts[i];
            sc.sphere_verts[i] = ModelVert {
                pos: n.scale(sr),
                nrm: n,
                u: 0.5 + n.x * 0.5,
                v: 0.5 + n.y * 0.5,
            };
        }
        for i in 0..SPHERE_TRIS {
            let [a, b, c] = cur_tris[i];
            let [wb, wc] = ensure_ccw_winding(
                s_verts[a as usize],
                s_verts[b as usize],
                s_verts[c as usize],
                s_verts[a as usize],
                b,
                c,
            );
            sc.sphere_idx[i] = [a, wb, wc];
        }

        // 3. Ground Plane (4x4 grid = 32 tris at y = -1.65)
        let floor_w = 3.4f32;
        let floor_z0 = -2.2f32;
        let floor_z1 = 3.0f32;
        for rz in 0..=FLOOR_N {
            let tz = (rz as f32) / (FLOOR_N as f32);
            let z = floor_z0 + (floor_z1 - floor_z0) * tz;
            for rx in 0..=FLOOR_N {
                let tx = (rx as f32) / (FLOOR_N as f32);
                let x = -floor_w + 2.0 * floor_w * tx;
                let idx = rz * (FLOOR_N + 1) + rx;
                sc.floor_verts[idx] = ModelVert {
                    pos: Vec3::new(x, -1.65, z),
                    nrm: Vec3::new(0.0, 1.0, 0.0),
                    u: tx * 8.0,
                    v: tz * 8.0,
                };
            }
        }
        let mut fi = 0usize;
        let n_up = Vec3::new(0.0, 1.0, 0.0);
        for rz in 0..FLOOR_N {
            for rx in 0..FLOOR_N {
                let a = (rz * (FLOOR_N + 1) + rx) as u16;
                let b = (rz * (FLOOR_N + 1) + (rx + 1)) as u16;
                let c = ((rz + 1) * (FLOOR_N + 1) + (rx + 1)) as u16;
                let d = ((rz + 1) * (FLOOR_N + 1) + rx) as u16;
                let pa = sc.floor_verts[a as usize].pos;
                let pb = sc.floor_verts[b as usize].pos;
                let pc = sc.floor_verts[c as usize].pos;
                let pd = sc.floor_verts[d as usize].pos;
                let [w1b, w1c] = ensure_ccw_winding(pa, pb, pc, n_up, b, c);
                sc.floor_idx[fi] = [a, w1b, w1c];
                fi += 1;
                let [w2c, w2d] = ensure_ccw_winding(pa, pc, pd, n_up, c, d);
                sc.floor_idx[fi] = [a, w2c, w2d];
                fi += 1;
            }
        }
    }
}

fn prepare_scene(angle: f32, light_angle: f32, pixel_ptr: *mut u32, frame_idx: u32) {
    let cam_pos = Vec3::new(CAM_X, CAM_Y, CAM_Z);
    let cam_fwd = Vec3::new(0.0, TARGET_Y - CAM_Y, -CAM_Z).normalize();
    let cam_right = Vec3::new(1.0, 0.0, 0.0);
    let cam_up = cam_fwd.cross(cam_right).normalize();

    let (sl, cl) = sin_cos_f32(light_angle);
    let light_pos = Vec3::new(2.35 * cl + 0.65, 3.65, -2.05 + 1.15 * sl);
    let light_target = Vec3::new(0.0, -0.45, 0.0);
    let key_dir = light_pos.sub(light_target).normalize();
    let lz_axis = key_dir.scale(-1.0); // light look direction
    let mut lx_axis = Vec3::new(0.0, 1.0, 0.0).cross(lz_axis);
    if lx_axis.dot(lx_axis) < 1.0e-5 {
        lx_axis = Vec3::new(1.0, 0.0, 0.0);
    } else {
        lx_axis = lx_axis.normalize();
    }
    let ly_axis = lz_axis.cross(lx_axis).normalize();

    let ortho_half = 3.5f32;
    let ortho_scale = ((SHADOW_RES as f32) * 0.5) / ortho_half;
    let sm_x = lx_axis.scale(ortho_scale);
    let sm_ox = ((SHADOW_RES as f32) * 0.5) - light_pos.dot(sm_x);
    let sm_y = ly_axis.scale(-ortho_scale);
    let sm_oy = ((SHADOW_RES as f32) * 0.5) - light_pos.dot(sm_y);
    let sm_z = lz_axis;
    let sm_oz = -light_pos.dot(sm_z);

    let rim_dir = Vec3::new(-0.72, 0.28, -0.63).normalize();

    let (sax, cax) = sin_cos_f32(angle * 0.65);
    let (say, cay) = sin_cos_f32(angle);
    let (saz, caz) = sin_cos_f32(angle * 0.38);
    let rotate_torus = |v: Vec3| -> Vec3 {
        let y1 = v.y * cax - v.z * sax;
        let z1 = v.y * sax + v.z * cax;
        let x2 = v.x * cay + z1 * say;
        let z2 = -v.x * say + z1 * cay;
        let x3 = x2 * caz - y1 * saz;
        let y3 = x2 * saz + y1 * caz;
        Vec3::new(x3, y3, z2)
    };

    let (so_s, so_c) = sin_cos_f32(angle * 1.35);
    let sphere_center = Vec3::new(1.68 * so_c, 0.25 + 0.34 * sin_cos_f32(angle * 2.1).0, 1.68 * so_s);

    let fov = (WIN_W as f32) * 0.85;
    let half_w = (WIN_W as f32) * 0.5;
    let half_h = (WIN_H as f32) * 0.5;

    let project_cam = |wp: Vec3, wn: Vec3, u: f32, v: f32| -> CamVert {
        let rel = wp.sub(cam_pos);
        let z_cam = rel.dot(cam_fwd).max(0.25);
        let x_cam = rel.dot(cam_right);
        let y_cam = rel.dot(cam_up);
        let iz = 1.0 / z_cam;
        CamVert {
            sx: half_w + x_cam * fov * iz,
            sy: half_h - y_cam * fov * iz,
            inv_z: iz,
            wx_iz: wp.x * iz,
            wy_iz: wp.y * iz,
            wz_iz: wp.z * iz,
            nx_iz: wn.x * iz,
            ny_iz: wn.y * iz,
            nz_iz: wn.z * iz,
            u_iz: u * iz,
            v_iz: v * iz,
        }
    };

    let mut cam_tris = 0usize;
    let mut shadow_tris = 0usize;

    // SAFETY: Exclusively called on master while workers wait between frames.
    unsafe {
        let sc = &*addr_of!(SCENE);
        let st = &mut *addr_of_mut!(RENDER_STATE);
        st.pixel_ptr = pixel_ptr;
        st.frame_idx = frame_idx;
        st.key_dir = key_dir;
        st.rim_dir = rim_dir;
        st.sm_x = sm_x;
        st.sm_ox = sm_ox;
        st.sm_y = sm_y;
        st.sm_oy = sm_oy;
        st.sm_z = sm_z;
        st.sm_oz = sm_oz;

        let mut push_cam_tri = |a: CamVert, b: CamVert, c: CamVert, mat_id: u8| {
            let area = (b.sx - a.sx) * (c.sy - a.sy) - (b.sy - a.sy) * (c.sx - a.sx);
            if area >= -0.25 {
                return;
            }
            let min_xf = a.sx.min(b.sx).min(c.sx);
            let max_xf = a.sx.max(b.sx).max(c.sx);
            let min_yf = a.sy.min(b.sy).min(c.sy);
            let max_yf = a.sy.max(b.sy).max(c.sy);
            if max_xf < 0.0 || max_yf < 0.0 || min_xf >= (WIN_W as f32) || min_yf >= (WIN_H as f32) {
                return;
            }
            let min_x = (min_xf.max(0.0) as usize).min(WIN_W - 1);
            let max_x = ((max_xf + 1.0).min((WIN_W - 1) as f32) as usize).min(WIN_W - 1);
            let min_y = (min_yf.max(0.0) as usize).min(WIN_H - 1);
            let max_y = ((max_yf + 1.0).min((WIN_H - 1) as f32) as usize).min(WIN_H - 1);
            if cam_tris < MAX_TRIS {
                st.cam_tris[cam_tris] = CamTri {
                    v0: a,
                    v1: b,
                    v2: c,
                    min_x,
                    max_x,
                    min_y,
                    max_y,
                    inv_area: 1.0 / area,
                    mat_id,
                };
                cam_tris += 1;
            }
        };

        let mut push_shadow_tri = |p0: Vec3, p1: Vec3, p2: Vec3| {
            let x0 = p0.dot(sm_x) + sm_ox;
            let y0 = p0.dot(sm_y) + sm_oy;
            let z0 = p0.dot(sm_z) + sm_oz;
            let x1 = p1.dot(sm_x) + sm_ox;
            let y1 = p1.dot(sm_y) + sm_oy;
            let z1 = p1.dot(sm_z) + sm_oz;
            let x2 = p2.dot(sm_x) + sm_ox;
            let y2 = p2.dot(sm_y) + sm_oy;
            let z2 = p2.dot(sm_z) + sm_oz;

            let area = (x1 - x0) * (y2 - y0) - (y1 - y0) * (x2 - x0);
            if area >= -0.15 {
                return;
            }
            let min_xf = x0.min(x1).min(x2);
            let max_xf = x0.max(x1).max(x2);
            let min_yf = y0.min(y1).min(y2);
            let max_yf = y0.max(y1).max(y2);
            if max_xf < 0.0 || max_yf < 0.0 || min_xf >= (SHADOW_RES as f32) || min_yf >= (SHADOW_RES as f32) {
                return;
            }
            let min_x = (min_xf.max(0.0) as usize).min(SHADOW_RES - 1);
            let max_x = ((max_xf + 1.0).min((SHADOW_RES - 1) as f32) as usize).min(SHADOW_RES - 1);
            let min_y = (min_yf.max(0.0) as usize).min(SHADOW_RES - 1);
            let max_y = ((max_yf + 1.0).min((SHADOW_RES - 1) as f32) as usize).min(SHADOW_RES - 1);
            if shadow_tris < MAX_SHADOW_TRIS {
                st.shadow_tris[shadow_tris] = ShadowTri {
                    x0, y0, z0, x1, y1, z1, x2, y2, z2, min_x, max_x, min_y, max_y, inv_area: 1.0 / area,
                };
                shadow_tris += 1;
            }
        };

        let ps = &mut *addr_of_mut!(PREP_SCRATCH);
        // Transform & submit Torus (before Floor for optimal Early-Z)
        let torus_offset = Vec3::new(0.0, 0.08, 0.0);
        for i in 0..TORUS_VERTS {
            let mv = sc.torus_verts[i];
            let wp = rotate_torus(mv.pos).add(torus_offset);
            let wn = rotate_torus(mv.nrm).normalize();
            ps.torus_wp[i] = wp;
            ps.torus_cv[i] = project_cam(wp, wn, mv.u, mv.v);
        }
        for tri in &sc.torus_idx {
            let (i0, i1, i2) = (tri[0] as usize, tri[1] as usize, tri[2] as usize);
            push_cam_tri(ps.torus_cv[i0], ps.torus_cv[i1], ps.torus_cv[i2], MAT_TORUS);
            push_shadow_tri(ps.torus_wp[i0], ps.torus_wp[i1], ps.torus_wp[i2]);
        }

        // Transform & submit Geodesic Sphere
        for i in 0..SPHERE_VERTS {
            let mv = sc.sphere_verts[i];
            let wp = mv.pos.add(sphere_center);
            ps.sph_wp[i] = wp;
            ps.sph_cv[i] = project_cam(wp, mv.nrm, mv.u, mv.v);
        }
        for tri in &sc.sphere_idx {
            let (i0, i1, i2) = (tri[0] as usize, tri[1] as usize, tri[2] as usize);
            push_cam_tri(ps.sph_cv[i0], ps.sph_cv[i1], ps.sph_cv[i2], MAT_SPHERE);
            push_shadow_tri(ps.sph_wp[i0], ps.sph_wp[i1], ps.sph_wp[i2]);
        }

        // Project Ground Plane last (Early-Z rejects pixels hidden behind Torus/Sphere!)
        for i in 0..FLOOR_VERTS {
            let mv = sc.floor_verts[i];
            ps.floor_cv[i] = project_cam(mv.pos, mv.nrm, mv.u, mv.v);
        }
        for tri in &sc.floor_idx {
            let (i0, i1, i2) = (tri[0] as usize, tri[1] as usize, tri[2] as usize);
            push_cam_tri(ps.floor_cv[i0], ps.floor_cv[i1], ps.floor_cv[i2], MAT_FLOOR);
        }

        st.cam_tri_count = cam_tris;
        st.shadow_tri_count = shadow_tris;
    }
}

fn render_shadow_strip(y_start: usize, y_end: usize) {
    // SAFETY: Each worker owns a disjoint `[y_start..y_end)` slice of `SHADOW_MAP`.
    unsafe {
        let st = &*addr_of!(RENDER_STATE);
        if st.shadow_ptr.is_null() {
            return;
        }
        let s_slice = core::slice::from_raw_parts_mut(
            st.shadow_ptr.add(y_start * SHADOW_RES),
            (y_end - y_start) * SHADOW_RES,
        );
        s_slice.fill(1.0e6);

        for t in &st.shadow_tris[..st.shadow_tri_count] {
            let ry0 = t.min_y.max(y_start);
            let ry1 = (t.max_y + 1).min(y_end);
            if ry0 >= ry1 {
                continue;
            }
            let step_x0 = t.y1 - t.y2;
            let step_x1 = t.y2 - t.y0;
            let step_x2 = t.y0 - t.y1;
            let step_y0 = t.x2 - t.x1;
            let step_y1 = t.x0 - t.x2;
            let step_y2 = t.x1 - t.x0;

            let px0 = (t.min_x as f32) + 0.5;
            let py0 = (ry0 as f32) + 0.5;
            let mut row_e0 = step_y0 * (py0 - t.y1) + step_x0 * (px0 - t.x1);
            let mut row_e1 = step_y1 * (py0 - t.y2) + step_x1 * (px0 - t.x2);
            let mut row_e2 = step_y2 * (py0 - t.y0) + step_x2 * (px0 - t.x0);
            let inv_a = t.inv_area;

            for y in ry0..ry1 {
                let mut e0 = row_e0;
                let mut e1 = row_e1;
                let mut e2 = row_e2;
                let row_off = (y - y_start) * SHADOW_RES;
                for x in t.min_x..=t.max_x {
                    if e0 <= 0.0 && e1 <= 0.0 && e2 <= 0.0 {
                        let w0 = e0 * inv_a;
                        let w1 = e1 * inv_a;
                        let w2 = 1.0 - w0 - w1;
                        let lz = w0 * t.z0 + w1 * t.z1 + w2 * t.z2;
                        let idx = row_off + x;
                        if lz < s_slice[idx] {
                            s_slice[idx] = lz;
                        }
                    }
                    e0 += step_x0;
                    e1 += step_x1;
                    e2 += step_x2;
                }
                row_e0 += step_y0;
                row_e1 += step_y1;
                row_e2 += step_y2;
            }
        }
    }
}

fn render_main_strip(y_start: usize, y_end: usize) {
    // SAFETY: Each worker writes strictly to its disjoint `[y_start..y_end)` strip of pixels and Z-buffer.
    unsafe {
        let st = &*addr_of!(RENDER_STATE);
        if st.pixel_ptr.is_null() || st.z_ptr.is_null() || st.shadow_ptr.is_null() {
            return;
        }
        let px_slice = core::slice::from_raw_parts_mut(
            st.pixel_ptr.add(y_start * WIN_W),
            (y_end - y_start) * WIN_W,
        );
        let z_slice = core::slice::from_raw_parts_mut(
            st.z_ptr.add(y_start * WIN_W),
            (y_end - y_start) * WIN_W,
        );
        let sm_slice = core::slice::from_raw_parts(st.shadow_ptr, SHADOW_PIXELS);

        // 1. Background sky gradient & 1/z clear (0.0 = far plane)
        for row_local in 0..(y_end - y_start) {
            let y = y_start + row_local;
            let t = ((WIN_H - 1 - y) * 255) / WIN_H;
            let bg_r = 10 + (t * 22) / 255;
            let bg_g = 14 + (t * 36) / 255;
            let bg_b = 28 + (t * 62) / 255;
            let bg_col = 0xFF00_0000 | ((bg_r as u32) << 16) | ((bg_g as u32) << 8) | (bg_b as u32);
            let off = row_local * WIN_W;
            px_slice[off..off + WIN_W].fill(bg_col);
            z_slice[off..off + WIN_W].fill(0.0);
        }

        let k_dir = st.key_dir;
        let r_dir = st.rim_dir;
        let sm_x = st.sm_x;
        let sm_y = st.sm_y;
        let sm_z = st.sm_z;
        let (sm_ox, sm_oy, sm_oz) = (st.sm_ox, st.sm_oy, st.sm_oz);

        // 2. Per-pixel perspective-correct Blinn-Phong + 2x2 PCF Soft Shadows
        for t in &st.cam_tris[..st.cam_tri_count] {
            let ry0 = t.min_y.max(y_start);
            let ry1 = (t.max_y + 1).min(y_end);
            if ry0 >= ry1 {
                continue;
            }
            let a = t.v0;
            let b = t.v1;
            let c = t.v2;
            let inv_a = t.inv_area;
            let mat = t.mat_id;

            let step_x0 = b.sy - c.sy;
            let step_x1 = c.sy - a.sy;
            let step_x2 = a.sy - b.sy;
            let step_y0 = c.sx - b.sx;
            let step_y1 = a.sx - c.sx;
            let step_y2 = b.sx - a.sx;

            let px0 = (t.min_x as f32) + 0.5;
            let py0 = (ry0 as f32) + 0.5;
            let mut row_e0 = step_y0 * (py0 - b.sy) + step_x0 * (px0 - b.sx);
            let mut row_e1 = step_y1 * (py0 - c.sy) + step_x1 * (px0 - c.sx);
            let mut row_e2 = step_y2 * (py0 - a.sy) + step_x2 * (px0 - a.sx);

            for y in ry0..ry1 {
                let mut e0 = row_e0;
                let mut e1 = row_e1;
                let mut e2 = row_e2;
                let row_off = (y - y_start) * WIN_W;

                for x in t.min_x..=t.max_x {
                    if e0 <= 0.0 && e1 <= 0.0 && e2 <= 0.0 {
                        let w0 = e0 * inv_a;
                        let w1 = e1 * inv_a;
                        let w2 = 1.0 - w0 - w1;
                        let inv_z = w0 * a.inv_z + w1 * b.inv_z + w2 * c.inv_z;
                        let idx = row_off + x;

                        // Early-Z reject BEFORE division, Blinn-Phong, or shadow map fetches
                        if inv_z > z_slice[idx] {
                            z_slice[idx] = inv_z;
                            let z = 1.0 / inv_z;

                            let wx = z * (w0 * a.wx_iz + w1 * b.wx_iz + w2 * c.wx_iz);
                            let wy = z * (w0 * a.wy_iz + w1 * b.wy_iz + w2 * c.wy_iz);
                            let wz = z * (w0 * a.wz_iz + w1 * b.wz_iz + w2 * c.wz_iz);

                            let mut nx = z * (w0 * a.nx_iz + w1 * b.nx_iz + w2 * c.nx_iz);
                            let mut ny = z * (w0 * a.ny_iz + w1 * b.ny_iz + w2 * c.ny_iz);
                            let mut nz = z * (w0 * a.nz_iz + w1 * b.nz_iz + w2 * c.nz_iz);

                            let u = z * (w0 * a.u_iz + w1 * b.u_iz + w2 * c.u_iz);
                            let v = z * (w0 * a.v_iz + w1 * b.v_iz + w2 * c.v_iz);

                            // Procedural material albedo + micro-bump perturbation on Torus
                            let (alb_r, alb_g, alb_b, spec_str) = if mat == MAT_TORUS {
                                // Triangle-wave micro-grooves along U/V for machined metal bump
                                let bu = ((u * 8.0) - ((u * 8.0) as i32 as f32) - 0.5).abs() - 0.25;
                                let bv = ((v * 8.0) - ((v * 8.0) as i32 as f32) - 0.5).abs() - 0.25;
                                nx += bu * 0.22;
                                ny += bv * 0.22;
                                nz -= bu * 0.14;
                                let sheen = 0.88 + 0.28 * (bu + bv);
                                (0.24 * sheen, 0.72 * sheen, 0.88 * sheen, 0.95)
                            } else if mat == MAT_SPHERE {
                                let band = (((v * 10.0) as i32) & 1) as f32;
                                (0.92 - 0.14 * band, 0.54 + 0.12 * band, 0.22 + 0.08 * band, 1.15)
                            } else {
                                let tx = (u as i32).wrapping_add(v as i32) & 1;
                                let rad = (wx * wx + wz * wz) * 0.065;
                                let fade = (1.0 - rad).max(0.25);
                                if tx == 0 {
                                    (0.80 * fade, 0.84 * fade, 0.90 * fade, 0.42)
                                } else {
                                    (0.16 * fade, 0.22 * fade, 0.31 * fade, 0.28)
                                }
                            };

                            let n_inv = inv_sqrt_f32(nx * nx + ny * ny + nz * nz);
                            nx *= n_inv;
                            ny *= n_inv;
                            nz *= n_inv;

                            let ndl_key = (nx * k_dir.x + ny * k_dir.y + nz * k_dir.z).max(0.0);

                            // 2x2 PCF Soft Shadow Lookup
                            let shadow = if ndl_key > 0.001 {
                                let su = wx * sm_x.x + wy * sm_x.y + wz * sm_x.z + sm_ox - 0.5;
                                let sv = wx * sm_y.x + wy * sm_y.y + wz * sm_y.z + sm_oy - 0.5;
                                let ix0 = su as isize;
                                let iy0 = sv as isize;
                                if ix0 >= 0 && iy0 >= 0 && (ix0 as usize) < SHADOW_RES - 1 && (iy0 as usize) < SHADOW_RES - 1 {
                                    let lz = wx * sm_z.x + wy * sm_z.y + wz * sm_z.z + sm_oz;
                                    let bias = 0.042 + 0.068 * (1.0 - ndl_key);
                                    let cmp_z = lz - bias;
                                    let ux = ix0 as usize;
                                    let uy = iy0 as usize;
                                    let srow0 = uy * SHADOW_RES + ux;
                                    let srow1 = srow0 + SHADOW_RES;
                                    let s00 = if cmp_z <= sm_slice[srow0] { 1.0f32 } else { 0.0 };
                                    let s10 = if cmp_z <= sm_slice[srow0 + 1] { 1.0f32 } else { 0.0 };
                                    let s01 = if cmp_z <= sm_slice[srow1] { 1.0f32 } else { 0.0 };
                                    let s11 = if cmp_z <= sm_slice[srow1 + 1] { 1.0f32 } else { 0.0 };
                                    let fx = su - (ix0 as f32);
                                    let fy = sv - (iy0 as f32);
                                    let pcf = (s00 * (1.0 - fx) + s10 * fx) * (1.0 - fy)
                                        + (s01 * (1.0 - fx) + s11 * fx) * fy;
                                    0.18 + 0.82 * pcf
                                } else {
                                    1.0
                                }
                            } else {
                                0.18
                            };

                            // View vector V = normalize(cam_pos - world_pos)
                            let mut vx = CAM_X - wx;
                            let mut vy = CAM_Y - wy;
                            let mut vz = CAM_Z - wz;
                            let v_inv = inv_sqrt_f32(vx * vx + vy * vy + vz * vz);
                            vx *= v_inv;
                            vy *= v_inv;
                            vz *= v_inv;

                            // Blinn-Phong Key Specular (exponent 32 via 5 squarings)
                            let key_spec = if ndl_key > 0.0 {
                                let hx = k_dir.x + vx;
                                let hy = k_dir.y + vy;
                                let hz = k_dir.z + vz;
                                let h_inv = inv_sqrt_f32(hx * hx + hy * hy + hz * hz);
                                let ndh = ((nx * hx + ny * hy + nz * hz) * h_inv).max(0.0);
                                let s2 = ndh * ndh;
                                let s4 = s2 * s2;
                                let s8 = s4 * s4;
                                let s16 = s8 * s8;
                                s16 * s16
                            } else {
                                0.0
                            };

                            // Secondary Cyan Rim/Fill Light
                            let ndl_rim = (nx * r_dir.x + ny * r_dir.y + nz * r_dir.z).max(0.0);

                            // Fresnel Rim Highlight: (1 - max(N.V, 0))^3
                            let ndv = (nx * vx + ny * vy + nz * vz).max(0.0);
                            let omv = 1.0 - ndv;
                            let fresnel = omv * omv * omv;

                            // Hemisphere Ambient
                            let hemi = 0.5 + 0.5 * ny;
                            let amb_r = 0.07 + 0.09 * hemi;
                            let amb_g = 0.09 + 0.13 * hemi;
                            let amb_b = 0.15 + 0.19 * hemi;

                            let diff_key = ndl_key * shadow * 1.45;
                            let spec_key = key_spec * shadow * spec_str * 1.55;

                            let raw_r = alb_r * (amb_r + diff_key * 1.08 + ndl_rim * 0.18)
                                + spec_key * 1.05
                                + fresnel * 0.22;
                            let raw_g = alb_g * (amb_g + diff_key * 0.96 + ndl_rim * 0.44)
                                + spec_key * 0.95
                                + fresnel * 0.48;
                            let raw_b = alb_b * (amb_b + diff_key * 0.80 + ndl_rim * 0.68)
                                + spec_key * 0.82
                                + fresnel * 0.72;

                            // Reinhard Tone Mapping: c / (1 + c)
                            let tm_r = ((raw_r / (1.0 + raw_r)) * 255.0) as u32;
                            let tm_g = ((raw_g / (1.0 + raw_g)) * 255.0) as u32;
                            let tm_b = ((raw_b / (1.0 + raw_b)) * 255.0) as u32;
                            px_slice[idx] = 0xFF00_0000
                                | (tm_r.min(255) << 16)
                                | (tm_g.min(255) << 8)
                                | tm_b.min(255);
                        }
                    }
                    e0 += step_x0;
                    e1 += step_x1;
                    e2 += step_x2;
                }
                row_e0 += step_y0;
                row_e1 += step_y1;
                row_e2 += step_y2;
            }
        }
    }
}

fn worker_exec_strip(tid: usize, n_workers: usize) {
    // SAFETY: Reading atomic `pass_mode` updated by master prior to `REQ_SEQ` release.
    let mode = unsafe { (*addr_of!(RENDER_STATE)).pass_mode };
    if mode == 1 {
        let strip_h = SHADOW_RES / n_workers;
        let y0 = tid * strip_h;
        let y1 = if tid + 1 == n_workers { SHADOW_RES } else { (tid + 1) * strip_h };
        render_shadow_strip(y0, y1);
    } else {
        let strip_h = WIN_H / n_workers;
        let y0 = tid * strip_h;
        let y1 = if tid + 1 == n_workers { WIN_H } else { (tid + 1) * strip_h };
        render_main_strip(y0, y1);
    }
}

extern "C" fn render_worker() -> ! {
    let tid = NEXT_WORKER_ID.fetch_add(1, Ordering::AcqRel);
    let n_workers = ACTIVE_WORKERS.load(Ordering::Acquire);
    let mut seen_seq = 0u32;

    loop {
        loop {
            let seq = REQ_SEQ.load(Ordering::Acquire);
            if seq != seen_seq {
                seen_seq = seq;
                break;
            }
            let _ = sys_futex_wait(&REQ_SEQ, seq, 5_000_000);
        }
        worker_exec_strip(tid, n_workers);
        fence(Ordering::Release);
        if DONE_REM.fetch_sub(1, Ordering::AcqRel) == 1 {
            DONE_SEQ.fetch_add(1, Ordering::Release);
            let _ = sys_futex_wake(&DONE_SEQ, 1);
        }
    }
}

#[inline]
fn dispatch_pass_smp(pass_mode: u32, n_workers: usize) {
    // SAFETY: Workers are idle waiting on `REQ_SEQ` while `pass_mode` is set.
    unsafe {
        (*addr_of_mut!(RENDER_STATE)).pass_mode = pass_mode;
    }
    DONE_REM.store(n_workers as u32, Ordering::Release);
    let target = DONE_SEQ.load(Ordering::Acquire).wrapping_add(1);
    fence(Ordering::SeqCst);
    REQ_SEQ.fetch_add(1, Ordering::Release);
    let _ = sys_futex_wake(&REQ_SEQ, n_workers);
    while DONE_SEQ.load(Ordering::Acquire) != target {
        let cur = DONE_SEQ.load(Ordering::Acquire);
        if cur == target {
            break;
        }
        let _ = sys_futex_wait(&DONE_SEQ, cur, 5_000_000);
    }
}

fn main() -> usize {
    let cpu_cnt = sys_sysinfo_get_value("hw.cpu.count").unwrap_or(2) as usize;
    let n_workers = cpu_cnt.clamp(2, MAX_WORKERS);
    ACTIVE_WORKERS.store(n_workers, Ordering::Release);

    uprintln!("=======================================================");
    uprintln!(
        "[demo3d] Starting {}x{} 2-Pass Shadow-Mapped Blinn-Phong Renderer (~{} tris, {} workers)...",
        WIN_W,
        WIN_H,
        MAX_TRIS,
        n_workers
    );
    uprintln!("=======================================================");

    build_scene_meshes();

    // Allocate Z_BUF (400x400 f32) and SHADOW_MAP (256x256 f32) outside small user stack
    let z_bytes = ((PIXELS * 4) + PAGE_SIZE_4K - 1) & !(PAGE_SIZE_4K - 1);
    let s_bytes = ((SHADOW_PIXELS * 4) + PAGE_SIZE_4K - 1) & !(PAGE_SIZE_4K - 1);
    let Ok(z_va) = sys_as_area_create(VirtAddr(0), z_bytes, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER) else {
        uprintln!("[demo3d] Failed to map Z_BUF");
        return 1;
    };
    let Ok(s_va) = sys_as_area_create(VirtAddr(0), s_bytes, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER) else {
        uprintln!("[demo3d] Failed to map SHADOW_MAP");
        return 1;
    };
    // SAFETY: Single-threaded initialization prior to worker dispatch.
    unsafe {
        let st = &mut *addr_of_mut!(RENDER_STATE);
        st.z_ptr = z_va.0 as *mut f32;
        st.shadow_ptr = s_va.0 as *mut f32;
    }

    let disp_phone = match Phone::connect_to_service(SERVICE_DISPLAY) {
        Ok(p) => p,
        Err(e) => {
            uprintln!("[demo3d] SERVICE_DISPLAY unavailable: {:?}", e);
            return 1;
        }
    };

    let win_pos = (WIN_X & 0xFFFF) | ((WIN_Y & 0xFFFF) << 16);
    let win_dim = (WIN_W & 0xFFFF) | ((WIN_H & 0xFFFF) << 16);
    let win_id = match disp_phone.call_sync(DISPLAY_CREATE_WINDOW, win_pos, win_dim, 0, 0) {
        Ok(ans) => ans.args[0],
        Err(e) => {
            uprintln!("[demo3d] DISPLAY_CREATE_WINDOW failed: {:?}", e);
            return 1;
        }
    };

    let mut bufs: [Option<*mut u32>; 2] = [None, None];
    for idx in 0..2 {
        if let Ok(ans) = disp_phone.call_sync(DISPLAY_GET_SHM, idx, win_id, 0, 0) {
            if let Ok(va) = disp_phone.share_in(VirtAddr(0), ans.args[0]) {
                bufs[idx] = Some(va as *mut u32);
            }
        }
    }
    let Some(p0) = bufs[0] else {
        uprintln!("[demo3d] Failed to map swapchain SHM buffers");
        return 1;
    };

    for _ in 0..n_workers {
        if sys_thread_create(render_worker as *const () as usize, 0).is_err() {
            uprintln!("[demo3d] Failed to spawn render worker thread");
            return 1;
        }
    }

    // Brief 1T vs NT SMP scaling probe (2 frames each)
    // SAFETY: `p0 + SWAPCHAIN_HEADER_BYTES/4` is mapped writable prior to first display submit.
    let warmup_ptr = unsafe { p0.add(SWAPCHAIN_HEADER_BYTES / 4) };
    let t1_start = sys_clock_monotonic_ns();
    for f in 0..2u32 {
        let a = (f as f32) * 0.1;
        prepare_scene(a, a * 0.6, warmup_ptr, f);
        render_shadow_strip(0, SHADOW_RES);
        render_main_strip(0, WIN_H);
    }
    let t1_us = sys_clock_monotonic_ns().saturating_sub(t1_start) / 1000;

    let t2_start = sys_clock_monotonic_ns();
    for f in 0..2u32 {
        let a = (f as f32) * 0.1;
        prepare_scene(a, a * 0.6, warmup_ptr, f);
        dispatch_pass_smp(1, n_workers);
        dispatch_pass_smp(2, n_workers);
    }
    let t2_us = sys_clock_monotonic_ns().saturating_sub(t2_start) / 1000;
    let avg_1t = t1_us / 2;
    let avg_nt = (t2_us / 2).max(1);
    let sp10 = (avg_1t * 10) / avg_nt;
    uprintln!(
        "[demo3d] SMP 3D speedup: 1T={} us/frame, {}T={} us/frame (speedup={}.{}x)",
        avg_1t,
        n_workers,
        avg_nt,
        sp10 / 10,
        sp10 % 10
    );

    let packed_xy = 0usize;
    let packed_wh = (WIN_W & 0xFFFF) | ((WIN_H & 0xFFFF) << 16);
    let mut back_idx = 0usize;
    let mut frame: u32 = 0;
    let mut pass1_ns: u64 = 0;
    let mut pass2_ns: u64 = 0;
    let mut batch_start_ns = sys_clock_monotonic_ns();
    let mut angle = 0.0f32;
    let mut light_angle = 0.0f32;

    loop {
        let buf_ptr = bufs[back_idx].unwrap_or(p0);
        // SAFETY: Wait for display compositor Futex Release Fence before overwriting `buf_ptr`.
        unsafe { SwapchainShmHeader::acquire_for_app(buf_ptr, 50_000_000); }
        // SAFETY: Valid mapped pixel payload right after `SWAPCHAIN_HEADER_BYTES`.
        let px_ptr = unsafe { buf_ptr.add(SWAPCHAIN_HEADER_BYTES / 4) };

        let t0 = sys_clock_monotonic_ns();
        prepare_scene(angle, light_angle, px_ptr, frame);
        dispatch_pass_smp(1, n_workers);
        let t1 = sys_clock_monotonic_ns();
        dispatch_pass_smp(2, n_workers);
        let t2 = sys_clock_monotonic_ns();

        pass1_ns = pass1_ns.saturating_add(t1.saturating_sub(t0));
        pass2_ns = pass2_ns.saturating_add(t2.saturating_sub(t1));

        // SAFETY: Mark swapchain frame ready for display compositor and signal update asynchronously.
        unsafe { SwapchainShmHeader::mark_submitted(buf_ptr); }
        let _ = disp_phone.call_notify(DISPLAY_UPDATE_WINDOW, win_id, packed_xy, packed_wh, back_idx);
        if bufs[1].is_some() {
            back_idx ^= 1;
        }

        angle += 0.038;
        light_angle += 0.022;
        frame = frame.wrapping_add(1);
        if (frame % 60) == 0 {
            let now = sys_clock_monotonic_ns();
            let elapsed_ns = now.saturating_sub(batch_start_ns).max(1);
            let p1_us = (pass1_ns / 60) / 1000;
            let p2_us = (pass2_ns / 60) / 1000;
            let total_us = (elapsed_ns / 60) / 1000;
            let fps_x10 = (60_000_000_000u64 * 10) / elapsed_ns;
            uprintln!(
                "[demo3d] 60 frames (400x400, ~{} tris, PerPixel-BlinnPhong+PCF2x2): pass1_shadow={} us, pass2_shade={} us, total={} us/frame ({}.{} FPS), threads={}",
                MAX_TRIS,
                p1_us,
                p2_us,
                total_us,
                fps_x10 / 10,
                fps_x10 % 10,
                n_workers
            );
            pass1_ns = 0;
            pass2_ns = 0;
            batch_start_ns = sys_clock_monotonic_ns();
        }
    }
}

quark_rt::entry!(main);

#[allow(dead_code)]
fn _keep_exit() {
    sys_thread_exit(0);
}
