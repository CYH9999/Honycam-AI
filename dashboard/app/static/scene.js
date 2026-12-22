// The 3D board. Everything here is built from code and only shows state it is given:
// it never invents activity. Units: 1 = 10 mm.
import * as THREE from "three";
import { OrbitControls } from "three/addons/OrbitControls.js";
import { RoundedBoxGeometry } from "three/addons/RoundedBoxGeometry.js";
import { RoomEnvironment } from "three/addons/RoomEnvironment.js";
import { PARTS, drawOled } from "./parts.js";

const PULSE = { login: 0xffb347, command: 0x5aa9ff, http: 0xe8edf2, refused: 0xff4a3d, alarm: 0xff4a3d };
const BOARD_Z = -4.0, TOP = 0.5;                 // board centre, height of its upper face
const BB = { x: 0.8, z: 2.6, w: 10.6, d: 5.5, h: 0.85 };   // breadboard
const PITCH = 0.254;

// millimetres on the board (SD card side = 0, header edge = 56) -> world.
// The board is turned so that the GPIO header faces the viewer.
const wx = px => (42.5 - px) / 10;
const wz = py => (py - 28) / 10 + BOARD_Z;
export const pinPos = n => {                     // physical header pin number -> world x, z
  const col = Math.floor((n - 1) / 2);
  return [wx(8.37 + 2.54 * col), wz(n % 2 ? 51.23 : 53.77)];
};
const col = x => BB.x + Math.round((x - BB.x) / PITCH) * PITCH;      // nearest breadboard column
const ROW = [2.22, 1.966, 1.712, 1.458, 1.204], RAIL_PLUS = 0.2, RAIL_GND = 0.454;

const std = (color, roughness = 0.6, metalness = 0, extra = {}) =>
  new THREE.MeshStandardMaterial({ color, roughness, metalness, ...extra });

function rng(seed) { return () => ((seed = Math.imul(seed ^ (seed >>> 15), 2246822519) + 0x9e3779b9 | 0) >>> 0) / 4294967296; }

function canvasTexture(w, h, draw) {
  const c = document.createElement("canvas"); c.width = w; c.height = h;
  draw(c.getContext("2d"), w, h);
  const t = new THREE.CanvasTexture(c);
  t.colorSpace = THREE.SRGBColorSpace; t.anisotropy = 8;
  return t;
}

export function createView(host, { onBlock, onHover }) {
  const renderer = new THREE.WebGLRenderer({ antialias: true, powerPreference: "high-performance" });
  renderer.setPixelRatio(Math.min(devicePixelRatio, 2));
  renderer.shadowMap.enabled = true;
  renderer.shadowMap.type = THREE.PCFShadowMap;
  renderer.shadowMap.autoUpdate = false;         // nothing moves except the button
  renderer.toneMapping = THREE.NeutralToneMapping;
  renderer.toneMappingExposure = 1.0;
  host.appendChild(renderer.domElement);

  const scene = new THREE.Scene();
  scene.background = new THREE.Color(0x15181c);
  scene.fog = new THREE.Fog(0x15181c, 34, 62);
  const pmrem = new THREE.PMREMGenerator(renderer);
  scene.environment = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
  scene.environmentIntensity = 0.38;
  pmrem.dispose();

  const camera = new THREE.PerspectiveCamera(30, 1, 1, 120);
  const controls = new OrbitControls(camera, renderer.domElement);
  Object.assign(controls, { enableDamping: true, dampingFactor: 0.08, enablePan: false, minDistance: 9, maxDistance: 44,
    minPolarAngle: 0.25, maxPolarAngle: 1.35, minAzimuthAngle: -1.2, maxAzimuthAngle: 1.2 });

  const key = new THREE.DirectionalLight(0xfff4e6, 2.6);
  key.position.set(-7, 15, 7); key.target.position.set(-1.5, 0, 0);
  key.castShadow = true;
  key.shadow.mapSize.set(2048, 2048); key.shadow.radius = 5; key.shadow.bias = -0.0004; key.shadow.normalBias = 0.03;
  Object.assign(key.shadow.camera, { left: -13, right: 11, top: 11, bottom: -11, near: 2, far: 36 });
  scene.add(key, key.target);

  const pickables = [];
  function add(geo, mat, x, y, z, o = {}) {
    const m = new THREE.Mesh(geo, mat);
    m.position.set(x, y, z);
    m.castShadow = o.cast ?? true; m.receiveShadow = o.receive ?? true;
    if (o.part) { m.userData.part = o.part; pickables.push(m); }
    (o.parent || scene).add(m);
    return m;
  }
  const rbox = (w, h, d, r = 0.05, s = 2) => new RoundedBoxGeometry(w, h, d, s, r);
  const box = (w, h, d) => new THREE.BoxGeometry(w, h, d);

  // ---------------------------------------------------------------- materials
  const M = {
    black: std(0x17181a, 0.55), chip: std(0x202225, 0.5), steel: std(0xa3a8ad, 0.36, 0.92), lid: std(0xb4b8bc, 0.42, 0.85),
    rim: std(0xc3c8cc, 0.28, 0.95), cavity: std(0x0b0c0e, 0.9, 0, { side: THREE.BackSide }), gold: std(0xe0b04a, 0.3, 0.95), hole: std(0x08090a, 0.9), white: std(0xeceae4, 0.7), blue: std(0x2463b4, 0.5),
    lead: std(0xaeb2b6, 0.35, 0.9), cable: std(0x59636d, 0.6), plug: std(0xb9c4cc, 0.25, 0, { transparent: true, opacity: 0.82 }),
  };

  // ---------------------------------------------------------------- desk
  const desk = add(new THREE.PlaneGeometry(140, 140), std(0x24282c, 0.95), 0, 0, 0, { cast: false });
  desk.rotation.x = -Math.PI / 2;
  add(rbox(19.4, 0.08, 14.6, 0.04), std(0x343a3f, 0.92), -1.8, 0.02, -0.9, { cast: false });   // work mat
  const FLOOR = 0.06;

  // ---------------------------------------------------------------- single-board computer
  const shape = new THREE.Shape(), W = 4.25, H = 2.8, R = 0.3;
  shape.moveTo(-W + R, -H); shape.lineTo(W - R, -H); shape.absarc(W - R, -H + R, R, -Math.PI / 2, 0);
  shape.lineTo(W, H - R); shape.absarc(W - R, H - R, R, 0, Math.PI / 2);
  shape.lineTo(-W + R, H); shape.absarc(-W + R, H - R, R, Math.PI / 2, Math.PI);
  shape.lineTo(-W, -H + R); shape.absarc(-W + R, -H + R, R, Math.PI, Math.PI * 1.5);
  const HOLES = [[3.5, 3.5], [61.5, 3.5], [3.5, 52.5], [61.5, 52.5]];
  for (const [px, py] of HOLES) {
    const h = new THREE.Path(); h.absarc(wx(px), -(wz(py) - BOARD_Z), 0.135, 0, Math.PI * 2, true); shape.holes.push(h);
  }
  // chips: [px, py, width, depth, height, material]
  const chips = [
    [43.6, 32.5, 11, 14, 1.0, M.chip], [60, 27, 7, 7, 0.9, M.chip], [17, 18, 5, 5, 0.8, M.chip], [55, 40, 6, 6, 0.9, M.chip],
    [24, 14, 3.5, 3.5, 0.8, M.chip], [33, 15.5, 4, 3, 0.8, M.chip], [12, 27, 3, 3, 0.8, M.chip], [12, 40, 12, 10, 1.7, M.lid],
  ];
  const keepOut = [[29.2, 32.5, 17, 17], [32.5, 52.5, 53, 7], [77, 45.75, 24, 17], [78, 27, 22, 16], [78, 9, 22, 16],
    [46.5, 11.5, 6, 24], [4.5, 23, 6, 24], [11.2, 4, 11, 10], [26, 4, 9, 10], [39.5, 4, 9, 10], [54, 7, 9, 15], [61.5, 45, 7, 7],
    ...HOLES.map(h => [...h, 8, 8]), ...chips];
  const free = (x, y, m = 1) => x > 2 && x < 83 && y > 2 && y < 54 &&
    !keepOut.some(k => Math.abs(x - k[0]) < k[2] / 2 + m && Math.abs(y - k[1]) < k[3] / 2 + m);

  const pcbTex = canvasTexture(2040, 1344, (g, w, h) => {
    const s = 24, X = px => w - px * s, Y = py => py * s, r = rng(11);
    g.fillStyle = "#17643a"; g.fillRect(0, 0, w, h);
    g.lineCap = g.lineJoin = "round";
    const trace = (pts, lw, c) => { g.strokeStyle = c; g.lineWidth = lw; g.beginPath(); pts.forEach((p, i) => g[i ? "lineTo" : "moveTo"](X(p[0]), Y(p[1]))); g.stroke(); };
    // bus between processor and memory, header fan-out, network and USB pairs, then local traces
    for (let i = 0; i < 13; i++) trace([[34, 26.5 + i], [40, 26.5 + i]], 4, "#2c8650");
    for (let i = 0; i < 20; i++) { const x = 8.4 + 2.54 * i, tx = 22.5 + i * 0.72; trace([[x, 50], [x, 47 - (i % 4) * 0.6], [tx, 44 - (i % 3) * 0.7], [tx, 40.5]], 4, "#2c8650"); }
    for (let i = 0; i < 4; i++) { trace([[58, 38.5 + i], [62, 38.5 + i], [66, 41 + i * 1.4]], 4, "#2c8650"); trace([[63.5, 24.5 + i], [68, 24.5 + i]], 4, "#2c8650"); trace([[60 + i, 23.4], [60 + i, 14 - i], [68, 8 - i]], 4, "#2c8650"); }
    for (let i = 0; i < 8; i++) trace([[45.2, 4 + i * 2], [42 - i * 0.6, 4 + i * 2], [35 - i, 14 + i], [35 - i, 24]], 3, "#277a48");
    for (let i = 0; i < 110; i++) {
      let x = 4 + r() * 78, y = 4 + r() * 46; const pts = [[x, y]];
      const dx = r() < 0.5 ? 1 : -1, dy = r() < 0.5 ? 1 : -1, a = 1 + r() * 5, b = 1 + r() * 3;
      pts.push([x + dx * a, y], [x + dx * (a + b), y + dy * b], [x + dx * (a + b), y + dy * (b + r() * 5)]);
      if (pts.every(p => free(p[0], p[1], 0))) {
        trace(pts, 3, "#277a48");
        for (const p of [pts[0], pts[3]]) { g.fillStyle = "#c9b26a"; g.beginPath(); g.arc(X(p[0]), Y(p[1]), 7, 0, 7); g.fill(); g.fillStyle = "#0c2c1a"; g.beginPath(); g.arc(X(p[0]), Y(p[1]), 3, 0, 7); g.fill(); }
      }
    }
    g.strokeStyle = "#dfe9df"; g.lineWidth = 3;                                     // silkscreen
    for (const k of [[29.2, 32.5, 16.6, 16.6], [43.6, 32.5, 12.4, 15.4], [32.5, 52.5, 52, 6], [60, 27, 8.4, 8.4], [55, 40, 7.4, 7.4]])
      g.strokeRect(X(k[0] + k[2] / 2), Y(k[1] - k[3] / 2), k[2] * s, k[3] * s);
    for (const [px, py] of HOLES) { g.fillStyle = "#d3b566"; g.beginPath(); g.arc(X(px), Y(py), 3 * s, 0, 7); g.fill(); }
    g.fillStyle = "#e9f1e9"; g.textAlign = "center"; g.textBaseline = "middle";
    const txt = (t, px, py, size) => { g.font = `600 ${size}px "Segoe UI", sans-serif`; g.fillText(t, X(px), Y(py)); };
    txt("GPIO", 66.5, 53, 26);
    g.beginPath(); g.moveTo(X(8.37), Y(49.2)); g.lineTo(X(7.6), Y(47.9)); g.lineTo(X(9.14), Y(47.9)); g.fill();   // pin 1 mark
    txt("CAMERA", 50.6, 20.5, 20); txt("HDMI0", 26, 9.4, 20); txt("HDMI1", 39.5, 9.4, 20); txt("USB-C 5V", 12, 9.4, 20);
  });
  pcbTex.repeat.set(1 / 8.5, 1 / 5.6); pcbTex.offset.set(0.5, 0.5);
  const pcbGeo = new THREE.ExtrudeGeometry(shape, { depth: 0.14, bevelEnabled: false, curveSegments: 10 });
  const pcb = add(pcbGeo, [std(0xffffff, 0.5, 0.05, { map: pcbTex }), std(0x1c4a30, 0.7)], 0, TOP - 0.14, BOARD_Z, { part: "board" });
  pcb.rotation.x = -Math.PI / 2;
  const standoff = new THREE.CylinderGeometry(0.22, 0.22, TOP - 0.14 - FLOOR, 6);
  const screw = new THREE.CylinderGeometry(0.24, 0.26, 0.1, 18);
  for (const [px, py] of HOLES) {
    add(standoff, M.gold, wx(px), (TOP - 0.14 + FLOOR) / 2, wz(py));
    add(screw, M.steel, wx(px), TOP + 0.05, wz(py));
  }
  const onBoard = (px, py, w, d, h, mat, part, geo) => add(geo || rbox(w / 10, h / 10, d / 10, 0.02), mat, wx(px), TOP + h / 20, wz(py), { part });
  for (const c of chips) onBoard(...c, "chip");
  onBoard(29.2, 32.5, 15, 15, 0.8, std(0x1d5b38, 0.6), "cpu");                      // processor substrate + metal lid
  const lidTex = canvasTexture(256, 256, (g, w, h) => {
    g.fillStyle = "#c4c7ca"; g.fillRect(0, 0, w, h); g.fillStyle = "#6d7276"; g.textAlign = "center";
    g.font = "600 30px 'Segoe UI', sans-serif"; g.fillText("ARM SoC", w / 2, 112); g.font = "22px 'Segoe UI', sans-serif"; g.fillText("simulated", w / 2, 150);
  });
  add(rbox(1.32, 0.1, 1.32, 0.04), std(0xffffff, 0.4, 0.75, { map: lidTex }), wx(29.2), TOP + 0.13, wz(32.5), { part: "cpu" });

  { // small resistors and capacitors, one draw call each
    const r = rng(5), spots = [];
    for (let i = 0; i < 4000 && spots.length < 150; i++) {
      const x = 3 + r() * 80, y = 4 + r() * 46;
      if (free(x, y, 0.9) && !(y > 43 && y < 48.5 && x > 28 && x < 65) && spots.every(p => Math.hypot(p[0] - x, p[1] - y) > 1.9)) spots.push([x, y, r() < 0.5, r()]);
    }
    const body = new THREE.InstancedMesh(box(0.11, 0.05, 0.07), std(0xffffff, 0.6), spots.length);
    const caps = new THREE.InstancedMesh(box(0.17, 0.045, 0.072), M.lead, spots.length);
    const m = new THREE.Matrix4(), q = new THREE.Quaternion(), up = new THREE.Vector3(0, 1, 0), one = new THREE.Vector3(1, 1, 1), c = new THREE.Color();
    spots.forEach(([x, y, turn, t], i) => {
      q.setFromAxisAngle(up, turn ? Math.PI / 2 : 0);
      m.compose(new THREE.Vector3(wx(x), TOP + 0.028, wz(y)), q, one);
      body.setMatrixAt(i, m); caps.setMatrixAt(i, m); body.setColorAt(i, c.set(t < 0.55 ? 0x1c1d1f : 0x9c7a52));
    });
    scene.add(body, caps);
  }

  // 40-pin header
  add(box(5.08, 0.25, 0.5), M.black, wx(32.5), TOP + 0.125, wz(52.5), { part: "header" });
  const pins = new THREE.InstancedMesh(box(0.065, 0.85, 0.065), M.gold, 40);
  for (let n = 1; n <= 40; n++) { const [x, z] = pinPos(n); pins.setMatrixAt(n - 1, new THREE.Matrix4().makeTranslation(x, TOP + 0.43, z)); }
  pins.castShadow = true; pins.userData.part = "header"; pickables.push(pins); scene.add(pins);
  add(box(0.5, 0.2, 0.5), M.black, wx(61.5), TOP + 0.1, wz(45));                    // 2x2 PoE header
  for (const [a, b] of [[-1, -1], [-1, 1], [1, -1], [1, 1]]) add(box(0.065, 0.6, 0.065), M.gold, wx(61.5) + a * 0.127, TOP + 0.3, wz(45) + b * 0.127);

  // network and USB ports: the openings face the ATTACKER laptop side
  const PORT = new THREE.Vector3(wx(87.4), TOP + 0.62, wz(45.75));
  // One port: a hollow metal shell with a flared rim. holes = [z offset, y centre, width, height] seen from the opening side.
  function port(py, front, len, h, w, holes, part) {
    const x = wx(front), z = wz(py), T = 0.05, IN = 1.0, mid = x + T + IN / 2;       // IN = hollow depth
    add(rbox(len - IN - T, h, w, 0.03), M.steel, x + T + IN + (len - IN - T) / 2, TOP + h / 2, z, { part });
    add(box(IN, T, w), M.steel, mid, TOP + h - T / 2, z, { part }); add(box(IN, T, w), M.steel, mid, TOP + T / 2, z, { part });
    for (const s of [-1, 1]) add(box(IN, h, T), M.steel, mid, TOP + h / 2, z + s * (w - T) / 2, { part });
    const f = new THREE.Shape(), a = w / 2 + 0.035, b = h + 0.03;
    f.moveTo(-a, 0.01); f.lineTo(a, 0.01); f.lineTo(a, b); f.lineTo(-a, b); f.closePath();
    for (const pts of holes) { const o = new THREE.Path(); pts.forEach(([u, v], k) => o[k ? "lineTo" : "moveTo"](u, v)); o.closePath(); f.holes.push(o); }
    const rim = add(new THREE.ExtrudeGeometry(f, { depth: T, bevelEnabled: true, bevelSize: 0.012, bevelThickness: 0.012, bevelSegments: 1 }), M.rim, x + T, TOP, z, { part }); rim.rotation.y = -Math.PI / 2;
    add(box(IN - 0.02, h - 0.12, w - 0.12), M.cavity, mid + 0.02, TOP + h / 2, z, { cast: false, receive: false });      // dark inside
  }
  const rect = (u, v, w, h) => [[u - w / 2, v - h / 2], [u + w / 2, v - h / 2], [u + w / 2, v + h / 2], [u - w / 2, v + h / 2]];
  const contacts = (n, step, w, len, x, y, z) => {                                  // gold contacts, one draw call
    const c = new THREE.InstancedMesh(box(len, 0.02, w), M.gold, n), m = new THREE.Matrix4();
    for (let i = 0; i < n; i++) c.setMatrixAt(i, m.makeTranslation(x, y, z + (i - (n - 1) / 2) * step)); scene.add(c);
  };
  port(45.75, 87.4, 2.14, 1.35, 1.6, [[[-0.6, 0.16], [-0.32, 0.16], [-0.32, 0.08], [0.32, 0.08], [0.32, 0.16], [0.6, 0.16], [0.6, 0.98], [-0.6, 0.98]]], "ethernet");
  contacts(8, 0.1, 0.045, 0.55, wx(87.4) + 0.42, TOP + 0.84, wz(45.75));
  for (const [py, tongue] of [[27, M.blue], [9, M.black]]) {
    port(py, 87.6, 1.75, 1.6, 1.42, [rect(0, 0.45, 1.2, 0.52), rect(0, 1.15, 1.2, 0.52)], "usb");
    add(box(0.9, 0.14, 1.3), M.steel, wx(87.6) + 0.52, TOP + 0.8, wz(py), { cast: false });                 // wall between the two sockets
    for (const y of [0.45, 1.15]) {
      add(box(0.8, 0.14, 1.0), tongue, wx(87.6) + 0.52, TOP + y + 0.1, wz(py), { cast: false });
      contacts(4, 0.24, 0.11, 0.5, wx(87.6) + 0.42, TOP + y + 0.025, wz(py));
    }
  }
  for (const [px, py, w, d] of [[73, 45.75, 0.5, 0.9], [80, 42.6, 0.7, 0.07], [80, 48.9, 0.7, 0.07]]) add(box(w, 0.012, d), std(0x6f757a, 0.5, 0.8), wx(px), TOP + 1.352, wz(py), { cast: false });
  for (const py of [27, 9]) for (const dz of [-0.42, 0.42]) add(box(0.7, 0.012, 0.16), std(0x6f757a, 0.5, 0.8), wx(80), TOP + 1.602, wz(py) + dz, { cast: false });
  onBoard(11.2, 3, 9, 7.4, 3.2, M.steel, "usbc"); onBoard(26, 3, 7, 7.6, 3, M.steel, "hdmi"); onBoard(39.5, 3, 7, 7.6, 3, M.steel, "hdmi");
  for (const [px, w] of [[11.2, 0.62], [26, 0.46], [39.5, 0.46]]) add(box(w, 0.13, 0.02), M.hole, wx(px), TOP + 0.16, wz(-0.75), { cast: false });
  onBoard(54, 6.5, 7, 12, 6, M.black, "audio");
  onBoard(4.5, 23, 3, 21, 4.5, M.black);                                            // display connector
  onBoard(46.5, 11.5, 3, 21, 5, M.black, "camera");                                 // camera connector
  add(box(1.3, 0.09, 1.2), M.steel, wx(5.5), TOP - 0.19, wz(28));                   // SD slot + card
  add(rbox(1.5, 0.07, 1.08, 0.03), std(0x24507c, 0.5), wx(3), TOP - 0.2, wz(28), { part: "sd" });

  // ---------------------------------------------------------------- camera module on a flat cable
  const CAM = new THREE.Vector3(2.2, 2.05, BOARD_Z - 3.7);
  {
    const g = new THREE.Group(); g.position.copy(CAM); scene.add(g);
    add(rbox(2.4, 2.3, 0.12, 0.05), std(0x17643a, 0.5), 0, 0, 0, { parent: g, part: "camera" });
    add(rbox(1.15, 1.15, 0.4, 0.06), M.black, 0, 0.18, 0.24, { parent: g, part: "camera" });
    const ring = add(new THREE.CylinderGeometry(0.44, 0.48, 0.34, 32), std(0x2a2c2f, 0.35, 0.4), 0, 0.18, 0.58, { parent: g, part: "camera" }); ring.rotation.x = Math.PI / 2;
    const lens = add(new THREE.SphereGeometry(0.36, 28, 14, 0, Math.PI * 2, 0, Math.PI / 2), new THREE.MeshPhysicalMaterial({ color: 0x0a1622, roughness: 0.05, clearcoat: 1, metalness: 0.2 }), 0, 0.18, 0.68, { parent: g, part: "camera" });
    lens.rotation.x = Math.PI / 2; lens.scale.y = 0.45;
    add(box(1.8, 0.28, 0.2), M.black, 0, -0.95, 0.14, { parent: g });
    for (const [x, y] of [[-1, 0.95], [1, 0.95], [-1, -0.55], [1, -0.55]]) { const s = add(screw, M.steel, x, y, 0.09, { parent: g }); s.rotation.x = Math.PI / 2; s.scale.setScalar(0.55); }
    add(rbox(2.0, 0.24, 1.2, 0.06), M.black, CAM.x, FLOOR + 0.12, CAM.z - 0.2);       // stand
    add(rbox(0.9, 2.2, 0.14, 0.04), M.black, CAM.x, FLOOR + 1.2, CAM.z - 0.14);
    // ribbon: the width turns from the connector direction (z) to the module direction (x)
    const path = new THREE.CatmullRomCurve3([
      new THREE.Vector3(wx(46.5), TOP + 0.45, wz(11.5)), new THREE.Vector3(wx(46.5), TOP + 1.5, wz(11.5)),
      new THREE.Vector3(wx(46.5) + 0.9, TOP + 1.9, wz(9)), new THREE.Vector3(CAM.x - 0.1, 1.35, CAM.z + 1.3),
      new THREE.Vector3(CAM.x, 0.75, CAM.z + 0.5), new THREE.Vector3(CAM.x, 1.05, CAM.z + 0.26)]);
    const n = 60, pos = [], uv = [], idx = [], half = 0.8;
    for (let i = 0; i <= n; i++) {
      const t = i / n, p = path.getPointAt(t), k = THREE.MathUtils.smoothstep(t, 0.12, 0.62), a = (1 - k) * Math.PI / 2;
      const dx = Math.cos(a) * half, dz = -Math.sin(a) * half;
      pos.push(p.x - dx, p.y, p.z - dz, p.x + dx, p.y, p.z + dz); uv.push(0, t, 1, t);
      if (i < n) { const b = i * 2; idx.push(b, b + 1, b + 2, b + 1, b + 3, b + 2); }
    }
    const geo = new THREE.BufferGeometry();
    geo.setAttribute("position", new THREE.Float32BufferAttribute(pos, 3)); geo.setAttribute("uv", new THREE.Float32BufferAttribute(uv, 2));
    geo.setIndex(idx); geo.computeVertexNormals();
    const tex = canvasTexture(128, 16, (c, w, h) => { c.fillStyle = "#e6e3da"; c.fillRect(0, 0, w, h); c.fillStyle = "#b9b4a6"; for (let x = 10; x < 118; x += 8) c.fillRect(x, 0, 3, h); c.fillStyle = "#3d6fb0"; c.fillRect(0, 0, 5, h); });
    add(geo, std(0xffffff, 0.6, 0, { map: tex, side: THREE.DoubleSide }), 0, 0, 0, { part: "camera" });
  }

  // ---------------------------------------------------------------- breadboard
  const S = FLOOR + BB.h;                                                           // its upper face
  const bbTex = canvasTexture(2120, 1100, (g, w, h) => {
    const s = 200, X = x => (x - BB.x + BB.w / 2) * s, Y = z => (z - BB.z + BB.d / 2) * s;
    g.fillStyle = "#e9e7e0"; g.fillRect(0, 0, w, h);
    g.fillStyle = "#d3d0c7"; g.fillRect(0, Y(BB.z) - 16, w, 32);
    const hole = (x, z) => { g.fillStyle = "#c2bfb5"; g.fillRect(X(x) - 13, Y(z) - 13, 26, 26); g.fillStyle = "#3a3a38"; g.fillRect(X(x) - 9, Y(z) - 9, 18, 18); };
    for (let i = -19; i <= 19; i++) {
      const x = BB.x + i * PITCH;
      for (const z of ROW) { hole(x, z); hole(x, 2 * BB.z - z); }
      if (i % 6) for (const z of [RAIL_PLUS, RAIL_GND]) { hole(x, z); hole(x, 2 * BB.z - z); }
    }
    for (const [z, c] of [[RAIL_PLUS - 0.17, "#c8453c"], [RAIL_GND + 0.17, "#3a63a8"], [2 * BB.z - RAIL_PLUS + 0.17, "#c8453c"], [2 * BB.z - RAIL_GND - 0.17, "#3a63a8"]]) { g.fillStyle = c; g.fillRect(60, Y(z) - 3, w - 120, 6); }
    g.fillStyle = "#b3261e"; g.textAlign = "center"; g.font = "700 42px 'Segoe UI', sans-serif"; g.fillText("BLOCK ATTACKER", X(-3.6), Y(4.3));
  });
  const bbSide = std(0xe4e2da, 0.75);
  add(box(BB.w, BB.h, BB.d), [bbSide, bbSide, std(0xffffff, 0.75, 0, { map: bbTex }), bbSide, bbSide, bbSide], BB.x, FLOOR + BB.h / 2, BB.z, { part: "breadboard" });

  // ---------------------------------------------------------------- wires
  const V = (x, y, z) => new THREE.Vector3(x, y, z);
  function wire(curve, color, r = 0.062) { add(new THREE.TubeGeometry(curve, 48, r, 8), std(color, 0.55), 0, 0, 0, { receive: false }); }
  const dupont = rbox(0.235, 1.25, 0.235, 0.02), tip = new THREE.CylinderGeometry(0.075, 0.075, 0.4, 10);
  function fromPin(n) { const [x, z] = pinPos(n); add(dupont, M.black, x, TOP + 0.27 + 0.625, z); return V(x, TOP + 1.5, z); }
  // header pin -> breadboard hole, coming down from above
  function jumper(n, color, x, z, lift) {
    const a = fromPin(n), b = V(x, S + 0.36, z);
    add(tip, M.black, x, S + 0.2, z);
    wire(new THREE.CubicBezierCurve3(a, V(a.x, a.y + lift, a.z + 0.1), V(b.x, b.y + lift + 0.9, b.z - 0.2), b), color);
  }
  function bridge(x1, z1, x2, z2, color, lift = 0.55) {
    wire(new THREE.CubicBezierCurve3(V(x1, S - 0.02, z1), V(x1, S + lift, z1), V(x2, S + lift, z2), V(x2, S - 0.02, z2)), color, 0.05);
  }

  // ---------------------------------------------------------------- LEDs
  const leds = {}, bodyGeo = new THREE.LatheGeometry([[0, 0], [0.36, 0], [0.36, 0.1], [0.3, 0.1], [0.3, 0.55], ...Array.from({ length: 9 }, (_, i) => [0.3 * Math.cos(i * Math.PI / 16), 0.55 + 0.3 * Math.sin(i * Math.PI / 16)])].map(p => new THREE.Vector2(...p)), 28);
  const glowTex = canvasTexture(128, 128, g => { const r = g.createRadialGradient(64, 64, 0, 64, 64, 64); r.addColorStop(0, "rgba(255,255,255,1)"); r.addColorStop(0.25, "rgba(255,255,255,.45)"); r.addColorStop(1, "rgba(255,255,255,0)"); g.fillStyle = r; g.fillRect(0, 0, 128, 128); });
  const glow = (color, size) => { const s = new THREE.Sprite(new THREE.SpriteMaterial({ map: glowTex, color, transparent: true, opacity: 0, depthWrite: false, blending: THREE.AdditiveBlending, toneMapped: false })); s.scale.setScalar(size); scene.add(s); return s; };
  for (const [part, pin, hdr, x, color, wireColor, lift] of [
    ["green", 17, 11, 1.1, 0x35d05a, 0x2f9e4f, 0.75], ["amber", 27, 13, 0.1, 0xff8a00, 0xe08a1e, 0.95], ["red", 22, 15, -0.9, 0xff3226, 0xc7342b, 1.15]]) {
    const a = col(x), k = a - PITCH, cx = a - PITCH / 2, y = S + 0.42, z = ROW[1];
    const mat = new THREE.MeshPhysicalMaterial({ color: new THREE.Color(color).multiplyScalar(0.3), roughness: 0.22, clearcoat: 0.6, transparent: true, opacity: 0.9, emissive: color, emissiveIntensity: 0 });
    add(bodyGeo, mat, cx, y, z, { part });
    const leg = new THREE.CylinderGeometry(0.028, 0.028, 0.5, 6);
    add(leg, M.lead, a, y - 0.2, z); add(leg, M.lead, k, y - 0.2, z);
    const light = new THREE.PointLight(color, 0, 3.2, 2); light.position.set(cx, y + 0.9, z + 0.3); scene.add(light);
    const halo = glow(color, 1.9); halo.position.set(cx, y + 0.5, z);
    leds[pin] = { mat, light, halo, level: 0, target: 0 };
    jumper(hdr, wireColor, a, ROW[3], lift);
    // 330 ohm resistor from the cathode column to the ground rail
    wire(new THREE.CatmullRomCurve3([V(k, S - 0.02, ROW[3]), V(k, S + 0.18, ROW[3] - 0.05), V(k, S + 0.2, 0.95), V(k, S + 0.18, RAIL_GND + 0.05), V(k, S - 0.02, RAIL_GND)]), 0xb0b4b8, 0.022);
    const res = add(new THREE.CapsuleGeometry(0.075, 0.34, 4, 12), std(0xcfb58a, 0.6), k, S + 0.2, 0.95); res.rotation.x = Math.PI / 2;
    [[-0.13, 0xd9822b], [-0.04, 0xd9822b], [0.05, 0x6b4423], [0.15, 0xc9a227]].forEach(([d, c]) => { const b = add(new THREE.CylinderGeometry(0.079, 0.079, 0.035, 12), std(c, 0.6), k, S + 0.2, 0.95 + d, { cast: false }); b.rotation.x = Math.PI / 2; });
  }

  // ---------------------------------------------------------------- buzzer
  const BZ = V(col(-2.1), S, ROW[0] - 0.1);
  add(new THREE.CylinderGeometry(0.6, 0.6, 0.9, 40), std(0x1b1c1e, 0.45), BZ.x, S + 0.47, BZ.z, { part: "buzzer" });
  add(new THREE.CylinderGeometry(0.12, 0.12, 0.02, 20), M.hole, BZ.x, S + 0.925, BZ.z, { part: "buzzer", cast: false });
  jumper(18, 0x8a8f95, col(BZ.x + 0.38), ROW[4], 1.4);
  bridge(col(BZ.x - 0.38), ROW[4], col(BZ.x - 0.38), RAIL_GND, 0x222428);
  const rings = Array.from({ length: 4 }, () => {
    const m = add(new THREE.TorusGeometry(0.62, 0.022, 8, 56), new THREE.MeshBasicMaterial({ color: 0xf2d9a8, transparent: true, opacity: 0, depthWrite: false }), BZ.x, S + 1, BZ.z, { cast: false, receive: false });
    m.rotation.x = Math.PI / 2; m.visible = false; return { m, t: 1 };
  });

  // ---------------------------------------------------------------- block button
  const BT = V(col(-3.6), S, BB.z);
  add(rbox(1.7, 0.42, 1.7, 0.08), M.black, BT.x, S + 0.21, BT.z, { part: "button" });
  add(new THREE.CylinderGeometry(0.74, 0.74, 0.12, 40), M.steel, BT.x, S + 0.47, BT.z, { part: "button" });
  const capMat = std(0xc9251c, 0.35, 0, { emissive: 0xc9251c, emissiveIntensity: 0.08 });
  const cap = add(new THREE.LatheGeometry([[0, 0], [0.62, 0], [0.62, 0.3], [0.58, 0.38], [0.5, 0.42], [0, 0.44]].map(p => new THREE.Vector2(...p)), 40), capMat, BT.x, S + 0.52, BT.z, { part: "button" });
  const capUp = cap.position.y;
  jumper(22, 0x3f78c9, col(BT.x + 0.5), ROW[3], 1.7);
  bridge(col(BT.x - 0.5), ROW[3], col(BT.x - 0.5), RAIL_GND, 0x222428, 0.7);

  // ---------------------------------------------------------------- OLED on a tilted holder
  const TILT = 0.72, OL = new THREE.Group();                                        // tilt: about 41 degrees
  OL.position.set(3.95, S + 1.02, 2.75); OL.rotation.x = -(Math.PI / 2 - TILT); scene.add(OL);
  add(rbox(4.2, 2.75, 0.12, 0.05), std(0x1b3b66, 0.55), 0, 0, 0, { parent: OL, part: "oled" });
  add(rbox(3.98, 2.13, 0.1, 0.03), M.black, 0, -0.12, 0.09, { parent: OL, part: "oled" });
  const oledCanvas = document.createElement("canvas"); oledCanvas.width = 1024; oledCanvas.height = 512;
  const oledTex = new THREE.CanvasTexture(oledCanvas); oledTex.colorSpace = THREE.SRGBColorSpace; oledTex.anisotropy = 8;
  add(new THREE.PlaneGeometry(3.84, 1.92), new THREE.MeshBasicMaterial({ map: oledTex, toneMapped: false }), 0, -0.12, 0.146, { parent: OL, part: "oled", cast: false, receive: false });
  for (const x of [-1.9, 1.9]) {                                                    // holder legs reach the breadboard
    add(box(0.12, 1.9, 0.12), M.black, OL.position.x + x, S + 0.92, 1.83); add(box(0.12, 0.2, 0.12), M.black, OL.position.x + x, S + 0.1, 3.7);
  }
  OL.updateMatrixWorld(true);
  const up = V(0, 1, 0).applyQuaternion(OL.quaternion);
  add(box(1.05, 0.2, 0.2), M.black, 0, 1.25, -0.14, { parent: OL });
  const oledPin = i => OL.localToWorld(V((i - 1.5) * PITCH, 1.42, -0.14));          // GND VCC SCL SDA
  const oledPlug = rbox(0.225, 0.8, 0.225, 0.02);
  const oledEnd = [0, 1, 2, 3].map(i => {
    const p = oledPin(i), m = add(oledPlug, M.black, 0, 0, 0); m.position.copy(p).addScaledVector(up, 0.38); m.quaternion.copy(OL.quaternion);
    return p.addScaledVector(up, 0.76);
  });
  for (const [n, i, color, lift] of [[3, 3, 0xe3c23a, 0.9], [5, 2, 0xe9ecef, 0.7]]) {   // SDA, SCL
    const a = fromPin(n), b = oledEnd[i];
    wire(new THREE.CubicBezierCurve3(a, V(a.x, a.y + lift, a.z), b.clone().addScaledVector(up, 0.8), b), color);
  }
  jumper(1, 0xd23b30, col(6.05), RAIL_PLUS, 1.3);
  jumper(6, 0x222428, col(2.05), RAIL_GND, 0.55);
  for (const [i, z, color] of [[0, RAIL_GND, 0x222428], [1, RAIL_PLUS, 0xd23b30]]) {
    const b = oledEnd[i], x = col(b.x - (i ? 0.3 : 0.55));
    wire(new THREE.CubicBezierCurve3(V(x, S - 0.02, z), V(x, S + 0.9, z - 0.1), b.clone().addScaledVector(up, 0.45), b), color, 0.055);
  }

  // ---------------------------------------------------------------- attacker laptop + network cable
  const LT = new THREE.Group(); LT.position.set(-8.0, FLOOR, 1.2); LT.rotation.y = 0.16; scene.add(LT);
  const shell = std(0x3a3e43, 0.45, 0.5);
  add(rbox(3.9, 0.18, 2.6, 0.07), shell, 0, 0.11, 0, { parent: LT, part: "attacker" });
  const keys = new THREE.InstancedMesh(box(0.23, 0.04, 0.2), M.black, 60);
  for (let i = 0; i < 60; i++) keys.setMatrixAt(i, new THREE.Matrix4().makeTranslation(-1.55 + (i % 12) * 0.282, 0.21, -0.85 + Math.floor(i / 12) * 0.25));
  LT.add(keys);
  add(box(1.1, 0.012, 0.65), std(0x2c3034, 0.5), 0, 0.205, 0.85, { parent: LT, cast: false });
  const lid = new THREE.Group(); lid.position.set(0, 0.2, -1.28); lid.rotation.x = -0.3; LT.add(lid);
  add(rbox(3.9, 2.6, 0.12, 0.05), shell, 0, 1.3, 0, { parent: lid, part: "attacker" });
  const lapCanvas = document.createElement("canvas"); lapCanvas.width = 768; lapCanvas.height = 496;
  const lapTex = new THREE.CanvasTexture(lapCanvas); lapTex.colorSpace = THREE.SRGBColorSpace; lapTex.anisotropy = 8;
  add(new THREE.PlaneGeometry(3.64, 2.35), new THREE.MeshBasicMaterial({ map: lapTex, toneMapped: false }), 0, 1.32, 0.066, { parent: lid, part: "attacker", cast: false, receive: false });
  LT.updateMatrixWorld(true);
  const J = LT.localToWorld(V(1.95, 0.13, 0.55)), Jo = LT.localToWorld(V(2.7, 0.13, 0.55));
  const cable = new THREE.CatmullRomCurve3([J, Jo, V(-4.95, FLOOR + 0.1, 1.3), V(-4.95, FLOOR + 0.1, -0.2), V(-5.7, 0.35, -1.7), V(PORT.x - 0.75, PORT.y, PORT.z), V(PORT.x + 0.1, PORT.y, PORT.z)], false, "centripetal");
  const CB = new THREE.Group(); scene.add(CB);
  add(new THREE.TubeGeometry(cable, 120, 0.095, 10), M.cable, 0, 0, 0, { parent: CB, part: "cable" });
  add(rbox(0.75, 0.55, 0.72, 0.04), M.plug, PORT.x - 0.22, PORT.y - 0.03, PORT.z, { parent: CB, part: "cable" });
  { const p = add(rbox(0.5, 0.16, 0.45, 0.03), M.plug, 0, 0, 0, { parent: CB, part: "cable" }); p.position.copy(J).lerp(Jo, 0.3); p.quaternion.copy(LT.quaternion); }
  const linkLed = add(box(0.03, 0.1, 0.14), new THREE.MeshBasicMaterial({ color: 0x223325 }), wx(87.6), TOP + 1.18, wz(45.75) + 0.5, { cast: false });

  // ---------------------------------------------------------------- attacker phone + wireless link (only for a mobile browser)
  const PH = new THREE.Group(); PH.position.set(-7.9, FLOOR, 1.5); PH.rotation.y = 0.12; PH.visible = false; scene.add(PH);
  const slab = new THREE.Group(); slab.position.set(0, 0.16, 0.5); slab.rotation.x = -0.5; PH.add(slab);
  add(rbox(2.7, 4.7, 0.24, 0.11, 4), std(0x4a4f55, 0.3, 0.8), 0, 2.35, 0, { parent: slab, part: "phone" });
  add(rbox(2.6, 4.6, 0.04, 0.02), std(0x08090a, 0.25), 0, 2.35, 0.115, { parent: slab, part: "phone", cast: false });
  add(box(0.05, 0.5, 0.1), M.black, 1.37, 3.3, 0, { parent: slab }); add(box(0.05, 0.8, 0.1), M.black, -1.37, 3.2, 0, { parent: slab });
  const phoneCanvas = document.createElement("canvas"); phoneCanvas.width = 560; phoneCanvas.height = 1000;
  const phoneTex = new THREE.CanvasTexture(phoneCanvas); phoneTex.colorSpace = THREE.SRGBColorSpace; phoneTex.anisotropy = 8;
  add(new THREE.PlaneGeometry(2.46, 4.39), new THREE.MeshBasicMaterial({ map: phoneTex, toneMapped: false }), 0, 2.35, 0.138, { parent: slab, part: "phone", cast: false, receive: false });
  add(rbox(1.7, 0.16, 1.5, 0.05), M.black, 0, 0.08, 0.1, { parent: PH });                                      // stand
  const leg = add(rbox(0.9, 2.6, 0.12, 0.04), M.black, 0, 1.15, -0.95, { parent: PH }); leg.rotation.x = 0.12;
  PH.updateMatrixWorld(true);
  const air = new THREE.QuadraticBezierCurve3(slab.localToWorld(V(1.2, 4.3, 0)), V(-5.9, 5.0, -2.2), V(PORT.x - 0.12, PORT.y, PORT.z));
  const dashes = new THREE.InstancedMesh(new THREE.CapsuleGeometry(0.055, 0.2, 4, 8), new THREE.MeshBasicMaterial({ color: 0x7cc0ff, toneMapped: false }), 13);
  { const m = new THREE.Matrix4(), q = new THREE.Quaternion(), one = V(1, 1, 1), y = V(0, 1, 0);
    for (let i = 0; i < 13; i++) { const t = (i + 0.5) / 13; dashes.setMatrixAt(i, m.compose(air.getPointAt(t), q.setFromUnitVectors(y, air.getTangentAt(t)), one)); } }
  dashes.userData.part = "wifi"; dashes.visible = false; pickables.push(dashes); scene.add(dashes);
  let link = cable;                                                                 // the way the pulses travel

  // pulses on the cable: a fixed pool, so a fast bot cannot slow the page
  const pulses = Array.from({ length: 12 }, () => {
    const m = add(new THREE.SphereGeometry(0.15, 14, 10), new THREE.MeshBasicMaterial({ color: 0xffffff, toneMapped: false }), 0, 0, 0, { cast: false, receive: false });
    m.visible = false; const g = glow(0xffffff, 1.5); g.visible = false; g.material.opacity = 0.85; return { m, g, t: -1, end: 1 };
  });
  let lastPulse = 0;

  // shield: two half shells that close around the network port
  const shieldMat = new THREE.MeshStandardMaterial({ color: 0xe4473a, emissive: 0xc02a1e, emissiveIntensity: 0.7, transparent: true, opacity: 0, side: THREE.FrontSide, depthWrite: false, depthTest: false, roughness: 0.3 });
  const shellGeo = new THREE.SphereGeometry(1.25, 28, 18, 0, Math.PI);
  const shells = [0, 1].map(i => { const g = new THREE.Group(); g.position.set(PORT.x - 0.1, PORT.y - 0.1, PORT.z); add(shellGeo, shieldMat, 0, 0, 0, { parent: g, cast: false, receive: false }).rotation.y = i * Math.PI; g.visible = false; scene.add(g); return g; });
  let shieldT = -1;

  // ---------------------------------------------------------------- camera movement
  const HOME = V(-1.5, 0.35, -0.55), HOME_DIR = V(-0.24, 1.0, 1).normalize();
  const FOCUS = V(2.3, 1.0, 1.9), FOCUS_DIR = V(-0.1, 0.98, 1).normalize();
  let homePos = V(), dragging = false, touched = -1e9, userMoved = false, tween = null;
  const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
  function computeHome() {
    const t = Math.tan(camera.fov * Math.PI / 360), byWidth = 9.6 / (t * camera.aspect) + 1.5, byHeight = 7.0 / t;
    homePos = HOME.clone().addScaledVector(HOME_DIR, Math.min(43, Math.max(byWidth, byHeight)));
  }
  function goHome() { camera.position.copy(homePos); controls.target.copy(HOME); controls.update(); wake(); }
  function moveTo(pos, target, ms, then) { tween = { p0: camera.position.clone(), t0: controls.target.clone(), pos, target, ms, start: performance.now(), then }; wake(ms + 100); }
  controls.addEventListener("start", () => { dragging = true; tween = null; clearTimeout(back); });
  controls.addEventListener("end", () => { dragging = false; touched = performance.now(); });
  controls.addEventListener("change", () => { if (dragging) userMoved = true; wake(400); });
  let back = 0, lastFocus = -1e9;
  function focusLogin() {
    const now = performance.now();
    if (reduced || dragging || userMoved || now - touched < 4000 || now - lastFocus < 14000) return;
    lastFocus = now;
    const dist = 15.5 * Math.max(1, 1.25 / camera.aspect);
    moveTo(FOCUS.clone().addScaledVector(FOCUS_DIR, dist), FOCUS, 1300, () => {
      back = setTimeout(() => { if (!dragging && !userMoved) moveTo(homePos, HOME, 1500); }, 3200);
    });
  }

  // ---------------------------------------------------------------- picking
  const ray = new THREE.Raycaster(), mouse = new THREE.Vector2(9, 9); let mouseDirty = false, down = null, hovered = null;
  const el = renderer.domElement;
  const place = e => { const r = el.getBoundingClientRect(); mouse.set((e.clientX - r.left) / r.width * 2 - 1, 1 - (e.clientY - r.top) / r.height * 2); return [e.clientX - r.left, e.clientY - r.top]; };
  function hit() { ray.setFromCamera(mouse, camera); const h = ray.intersectObjects(pickables, false).find(h => { for (let o = h.object; o; o = o.parent) if (!o.visible) return false; return true; }); return h ? h.object.userData.part : null; }
  let mouseXY = [0, 0];
  el.addEventListener("pointermove", e => { mouseXY = place(e); mouseDirty = true; wake(); });
  el.addEventListener("pointerleave", () => { hovered = null; onHover(null); el.style.cursor = "grab"; });
  el.addEventListener("pointerdown", e => { down = [e.clientX, e.clientY]; });
  el.addEventListener("pointerup", e => {
    if (!down || Math.hypot(e.clientX - down[0], e.clientY - down[1]) > 5) return;
    const xy = place(e), part = hit(); down = null;
    if (part === "button") onBlock();
    onHover(part && PARTS[part] ? part : null, ...xy);
  });

  // ---------------------------------------------------------------- state from the device
  let state = null, capTarget = capUp, activeUntil = 0;
  function wake(ms = 250) { activeUntil = Math.max(activeUntil, performance.now() + ms); start(); }
  function oled(lines) { drawOled(oledCanvas, lines); oledTex.needsUpdate = true; }
  function attacker(a) {
    const phone = !!a?.mobile;
    if (phone !== PH.visible) {
      PH.visible = dashes.visible = phone; LT.visible = CB.visible = !phone; link = phone ? air : cable;
      for (const p of pulses) { p.t = -1; p.m.visible = p.g.visible = false; }
      renderer.shadowMap.needsUpdate = true;
    }
    const cv = phone ? phoneCanvas : lapCanvas, g = cv.getContext("2d"), w = cv.width, h = cv.height, k = phone ? 0.8 : 1, y = phone ? 150 : 0;
    g.fillStyle = "#0c0f12"; g.fillRect(0, 0, w, h); g.textAlign = "center"; g.textBaseline = "middle";
    if (phone) { g.fillStyle = "#30363c"; g.beginPath(); g.roundRect(w / 2 - 70, 26, 140, 26, 13); g.fill(); g.fillRect(w / 2 - 90, h - 34, 180, 8); }
    g.fillStyle = a?.blocked ? "#ff6156" : "#e9edf1"; g.font = `700 ${122 * k}px 'Segoe UI', sans-serif`; g.fillText("ATTACKER", w / 2, 160 + y, w - 24);
    g.fillStyle = a ? "#ffb347" : "#7d8791"; g.font = `600 ${phone ? 90 : 82}px Consolas, monospace`; g.fillText(a ? a.ip : "not connected", w / 2, 300 + y, w - 40);
    if (a) { g.fillStyle = "#aab4bf"; g.font = "600 60px Consolas, monospace"; g.fillText(a.blocked ? "BLOCKED" : phone ? "WEB" : a.proto.toUpperCase(), w / 2, 405 + y); }
    (phone ? phoneTex : lapTex).needsUpdate = true; linkLed.material.color.set(a && !a.blocked && !phone ? 0x49e06d : 0x223325); wake();
  }
  function setState(s) {
    const old = state?.pins || {}; state = s;
    const p = s?.pins || {};
    for (const pin in leds) leds[pin].target = p[pin] ? 1 : 0;
    if (p[24] && !old[24]) { const r = rings.find(r => r.t >= 1); if (r) r.t = 0; }
    capTarget = p[25] === 0 ? capUp - 0.26 : capUp;
    if (p[22] && !old[22] && old[22] !== undefined) focusLogin();
    oled(s ? s.display : []);
    wake(700);
  }
  function pulse(kind) {
    const now = performance.now(); if (document.hidden || now - lastPulse < 45) return;
    const p = pulses.find(p => p.t < 0); if (!p) return;
    lastPulse = now; p.t = 0; p.end = kind === "refused" ? 0.9 : 1;
    p.m.material.color.set(PULSE[kind]); p.g.material.color.set(PULSE[kind]); wake(1500);
  }
  function shield() { shieldT = 0; wake(3500); }

  const tagEl = document.createElement("div"); tagEl.className = "tag"; tagEl.textContent = "Virtual Raspberry Pi"; host.appendChild(tagEl);
  const TAG = V(wx(78), TOP + 2.0, wz(3)), tag = V();

  // ---------------------------------------------------------------- render loop (sleeps when nothing changes)
  let raf = 0, last = 0, frames = 0, slowSum = 0, slow = 0, level = 0;
  const stats = { fps: 0, level: 0 };
  let inTick = false;
  function start() {               // exactly one frame may be scheduled, also when called from inside tick()
    if (raf || document.hidden) return;
    if (!inTick) last = performance.now();
    raf = requestAnimationFrame(tick);
  }
  document.addEventListener("visibilitychange", () => { if (document.hidden) { cancelAnimationFrame(raf); raf = 0; } else wake(500); });

  function tick(now) {
    raf = 0; inTick = true;
    const raw = Math.max(0, now - last) / 1000, dt = Math.min(raw, 0.05); last = now;   // a frame can be stamped before start()
    let busy = now < activeUntil;
    // quality drops only after two slow windows in a row, not after one hiccup
    if (raw > 0 && raw < 0.5) { slowSum += raw; if (++frames === 90) { stats.fps = Math.round(90 / slowSum); frames = slowSum = 0; slow = stats.fps < 42 && now > 6000 ? slow + 1 : 0; if (slow === 2 && level < 2) { slow = 0; lowerQuality(); } } }

    if (tween) {
      const k = Math.min(1, Math.max(0, now - tween.start) / tween.ms), e = k < 0.5 ? 4 * k * k * k : 1 - Math.pow(-2 * k + 2, 3) / 2;
      camera.position.lerpVectors(tween.p0, tween.pos, e); controls.target.lerpVectors(tween.t0, tween.target, e);
      if (k === 1) { const f = tween.then; tween = null; f?.(); } busy = true;
    }
    if (controls.update()) busy = true;

    for (const pin in leds) {
      const l = leds[pin]; if (l.level !== l.target) { l.level += Math.sign(l.target - l.level) * Math.min(Math.abs(l.target - l.level), dt * 14); busy = true; }
      l.mat.emissiveIntensity = l.level * 1.05; l.light.intensity = l.level * 1.1; l.halo.material.opacity = l.level * 0.2;
    }
    if (Math.abs(cap.position.y - capTarget) > 0.001) { cap.position.y += (capTarget - cap.position.y) * Math.min(1, dt * 22); capMat.emissiveIntensity = 0.08 + (capUp - cap.position.y) * 2; renderer.shadowMap.needsUpdate = true; busy = true; }
    for (const r of rings) if (r.t < 1) { r.t = Math.min(1, r.t + dt / 0.7); r.m.visible = r.t < 1; r.m.scale.setScalar(1 + r.t * 1.5); r.m.position.y = S + 1 + r.t * 0.8; r.m.material.opacity = (1 - r.t) * 0.9; busy = true; }
    for (const p of pulses) if (p.t >= 0) {
      p.t += dt / 0.85; const stop = p.t >= p.end;
      if (stop && (p.end === 1 || p.t > p.end + 0.35)) { p.t = -1; p.m.visible = p.g.visible = false; }
      else {
        link.getPointAt(Math.min(p.t, p.end), p.m.position); p.g.position.copy(p.m.position); p.m.visible = p.g.visible = true;
        p.g.scale.setScalar(stop ? 1.5 + (p.t - p.end) * 7 : 1.5); p.g.material.opacity = stop ? 0.85 * (1 - (p.t - p.end) / 0.35) : 0.85;
      } busy = true;
    }
    if (shieldT >= 0) {
      shieldT += dt; const c = Math.min(1, shieldT / 0.45), open = (1 - c * c * (3 - 2 * c)) * 1.5, fade = shieldT > 2.4 ? Math.max(0, 1 - (shieldT - 2.4) / 0.6) : 1;
      shells[0].rotation.y = open; shells[1].rotation.y = -open; shieldMat.opacity = 0.42 * c * fade;
      shells.forEach(s => s.visible = fade > 0); if (!fade) shieldT = -1; busy = true;
    }
    if (mouseDirty && !dragging) {
      mouseDirty = false; const part = hit(); el.style.cursor = part === "button" ? "pointer" : "grab";
      if (part !== hovered || part) { hovered = part; onHover(part && PARTS[part] ? part : null, ...mouseXY); }
    }
    tag.copy(TAG).project(camera);
    tagEl.style.transform = `translate(-50%,-100%) translate(${((tag.x + 1) / 2 * host.clientWidth).toFixed(1)}px,${((1 - tag.y) / 2 * host.clientHeight).toFixed(1)}px)`;
    renderer.render(scene, camera);
    if (busy) start();
    inTick = false;
  }
  function lowerQuality() {
    level++; stats.level = level;
    if (level === 1) { key.castShadow = false; } else renderer.setPixelRatio(1);
    wake();
  }

  new ResizeObserver(() => {
    const w = host.clientWidth, h = host.clientHeight; if (!w || !h) return;
    renderer.setSize(w, h); camera.aspect = w / h; camera.updateProjectionMatrix(); computeHome();
    if (!userMoved && !tween) goHome(); wake();
  }).observe(host);
  renderer.shadowMap.needsUpdate = true;
  oled([]); attacker(null);

  return { setState, pulse, shield, setAttacker: attacker, stats, renderer,
    resetView() { userMoved = false; touched = -1e9; clearTimeout(back); moveTo(homePos, HOME, reduced ? 1 : 700); } };
}
