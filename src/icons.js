// Draws the toolbar icon (shield + glyph) in the verdict colour.

export const COLORS = {
  green: "#16a34a",
  amber: "#d97706",
  red: "#dc2626",
  gray: "#6b7280",
  scanning: "#2563eb",
};

function shieldPath(ctx, s) {
  ctx.beginPath();
  ctx.moveTo(0.5 * s, 0.04 * s);
  ctx.lineTo(0.9 * s, 0.18 * s);
  ctx.lineTo(0.9 * s, 0.48 * s);
  ctx.bezierCurveTo(0.9 * s, 0.73 * s, 0.72 * s, 0.89 * s, 0.5 * s, 0.97 * s);
  ctx.bezierCurveTo(0.28 * s, 0.89 * s, 0.1 * s, 0.73 * s, 0.1 * s, 0.48 * s);
  ctx.lineTo(0.1 * s, 0.18 * s);
  ctx.closePath();
}

function glyph(ctx, s, verdict) {
  ctx.strokeStyle = "#fff";
  ctx.lineCap = "round";
  ctx.lineJoin = "round";
  ctx.lineWidth = Math.max(1.6, s * 0.11);
  ctx.beginPath();
  if (verdict === "green") {
    ctx.moveTo(0.31 * s, 0.5 * s);
    ctx.lineTo(0.45 * s, 0.64 * s);
    ctx.lineTo(0.7 * s, 0.36 * s);
  } else if (verdict === "red") {
    ctx.moveTo(0.35 * s, 0.33 * s);
    ctx.lineTo(0.65 * s, 0.65 * s);
    ctx.moveTo(0.65 * s, 0.33 * s);
    ctx.lineTo(0.35 * s, 0.65 * s);
  } else if (verdict === "amber") {
    ctx.moveTo(0.5 * s, 0.28 * s);
    ctx.lineTo(0.5 * s, 0.55 * s);
    ctx.moveTo(0.5 * s, 0.7 * s);
    ctx.lineTo(0.5 * s, 0.71 * s);
  } else if (verdict === "scanning") {
    ctx.arc(0.5 * s, 0.5 * s, 0.17 * s, 0, Math.PI * 1.5);
  } else {
    ctx.moveTo(0.33 * s, 0.5 * s);
    ctx.lineTo(0.67 * s, 0.5 * s);
  }
  ctx.stroke();
}

export function iconImageData(verdict) {
  const out = {};
  for (const size of [16, 32]) {
    const canvas = new OffscreenCanvas(size, size);
    const ctx = canvas.getContext("2d");
    shieldPath(ctx, size);
    ctx.fillStyle = COLORS[verdict] || COLORS.gray;
    ctx.fill();
    glyph(ctx, size, verdict);
    out[size] = ctx.getImageData(0, 0, size, size);
  }
  return out;
}
