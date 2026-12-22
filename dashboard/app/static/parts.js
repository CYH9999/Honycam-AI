// Shared by the 3D scene and the 2D fallback.
// Label of each part: name, pin, and the gpiozero line in honeypot/app/hardware.py that drives it.
export const PARTS = {
  green:      ["Green LED", "GPIO17 (pin 11)", "green.on()"],
  amber:      ["Amber LED", "GPIO27 (pin 13)", "amber.blink()"],
  red:        ["Red LED", "GPIO22 (pin 15)", "red.on()"],
  buzzer:     ["Buzzer", "GPIO24 (pin 18)", "buzzer.beep()"],
  button:     ["Block button", "GPIO25 (pin 22)", "button.when_pressed = _on_button_pressed"],
  oled:       ["OLED display (simulated)", "GPIO2 / GPIO3 (pins 3, 5)", "oled.show(...)"],
  board:      ["Virtual Raspberry Pi", "runs the honeypot"],
  cpu:        ["Processor", "simulated, not emulated"],
  header:     ["40-pin GPIO header"],
  ethernet:   ["Ethernet port", "SSH 2222, Telnet 2323, HTTP 8080"],
  camera:     ["Camera module", "the device pretends to be an IP camera"],
  breadboard: ["Breadboard"],
  cable:      ["Network cable", "one pulse = one real event"],
  attacker:   ["Attacker", "lab network 172.31.0.0/24"],
  phone:      ["Attacker phone", "web browser on the camera page"],
  wifi:       ["Wireless link", "one pulse = one real event"],
  sd:         ["SD card"], usb: ["USB ports"], usbc: ["USB-C power"], hdmi: ["Micro-HDMI"], audio: ["Audio jack"],
};

// The real text lines of the device display.
export function drawOled(canvas, lines) {
  const g = canvas.getContext("2d"), w = canvas.width, h = canvas.height;
  g.fillStyle = "#020406"; g.fillRect(0, 0, w, h);
  const used = (lines || []).slice(0, 4);
  while (used.length && !used[used.length - 1]) used.pop();
  if (!used.length) return;
  g.textAlign = "center"; g.textBaseline = "middle";
  const step = h / Math.max(used.length, 3);
  const y0 = (h - step * used.length) / 2;
  used.forEach((t, i) => {
    let size = Math.min(step * 0.82, 150);
    g.font = `700 ${size}px Consolas, "Cascadia Mono", monospace`;
    const tw = g.measureText(t).width;
    if (tw > w * 0.94) { size *= w * 0.94 / tw; g.font = `700 ${size}px Consolas, "Cascadia Mono", monospace`; }
    g.fillStyle = i === 0 ? "#ffd977" : "#d6ecff";       // two-colour OLED: yellow top, light blue below
    g.fillText(t, w / 2, y0 + step * (i + 0.53));
  });
}
