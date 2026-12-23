// Plate carrée terrain and city lights. Only assigned sites create markers.
const image = new Image();
image.src = "/terrain.webp";
const clamp = (x, l, h) => Math.min(h, Math.max(l, x));
const wrap = (x) => ((x + 540) % 360) - 180;
const labels = [
  [-104, 49, "NORTH AMERICA"],
  [-61, -15, "SOUTH AMERICA"],
  [19, 6, "AFRICA"],
  [22, 52, "EUROPE"],
  [89, 47, "ASIA"],
  [135, -25, "AUSTRALIA"],
  [-150, 5, "PACIFIC OCEAN"],
  [76, -23, "INDIAN OCEAN"],
  [-38, 22, "ATLANTIC OCEAN"],
];
const countries = [
  [79, 22, "INDIA"],
  [68, 30, "PAKISTAN"],
  [85, 28.7, "NEPAL"],
  [104, 36, "CHINA"],
  [100, 16, "THAILAND"],
  [90, 24, "BANGLADESH"],
  [96, 21, "MYANMAR"],
  [80, 7, "SRI LANKA"],
  [55, 32, "IRAN"],
  [44, 24, "SAUDI ARABIA"],
  [121, 14, "PHILIPPINES"],
  [134, -24, "AUSTRALIA"],
  [107, -3, "INDONESIA"],
  [140, 37, "JAPAN"],
  [80, 48, "KAZAKHSTAN"],
  [27, 27, "EGYPT"],
  [39, 9, "ETHIOPIA"],
  [18, 1, "CONGO"],
  [24, -30, "SOUTH AFRICA"],
  [9, 51, "GERMANY"],
  [2, 46, "FRANCE"],
  [-4, 40, "SPAIN"],
  [16, 42, "ITALY"],
  [-3, 55, "UNITED KINGDOM"],
  [35, 39, "TÜRKİYE"],
  [67, 61, "RUSSIA"],
  [-100, 39, "UNITED STATES"],
  [-103, 24, "MEXICO"],
  [-104, 56, "CANADA"],
  [-55, -12, "BRAZIL"],
  [-65, -36, "ARGENTINA"],
];
export const coordinates = (lat, lng) =>
  Math.abs(lat).toFixed(2) +
  "°" +
  (lat < 0 ? "S" : "N") +
  "  " +
  Math.abs(lng).toFixed(2) +
  "°" +
  (lng < 0 ? "W" : "E");
export function attachMap(root, assets, current, state, onSelect) {
  const canvas = root.querySelector("canvas"),
    ctx = canvas.getContext("2d"),
    legend = root.querySelector(".coords");
  const site = current?.site;
  const marks = assets
    .filter((a) => a.site)
    .map((asset) => {
      const el = document.createElement("button");
      el.className = "beacon" + (current.id === asset.id ? " chosen" : "");
      el.setAttribute("aria-label", "Focus " + asset.hostname);
      el.title = asset.hostname + " · " + asset.site.name;
      if (current.id === asset.id) {
        const caption = document.createElement("span");
        caption.textContent = asset.site.name;
        el.append(caption);
      }
      el.onclick = () => onSelect(asset.id);
      root.querySelector(".pins").append(el);
      return { el, asset };
    });
  let w, h, f, drag;
  const reset = () =>
    Object.assign(
      state,
      site
        ? { lng: site.lng, lat: site.lat, zoom: 3.8 }
        : { lng: 10, lat: 16, zoom: 1 },
    );
  if (!state.zoom) reset();
  function paint() {
    if (!canvas.isConnected) return;
    w = canvas.clientWidth;
    h = canvas.clientHeight;
    if (!w || !h) return;
    const dpr = Math.min(2, devicePixelRatio || 1);
    if (
      canvas.width !== Math.round(w * dpr) ||
      canvas.height !== Math.round(h * dpr)
    ) {
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    f = Math.max(w / 360, h / 180) * state.zoom;
    state.lng = wrap(state.lng);
    const limit = 90 - h / (2 * f);
    state.lat = clamp(state.lat, -limit, limit);
    const left = w / 2 - (180 + state.lng) * f,
      top = h / 2 + (state.lat - 90) * f;
    ctx.fillStyle = "#0a1c36";
    ctx.fillRect(0, 0, w, h);
    if (image.naturalWidth)
      for (const step of [-1, 0, 1])
        ctx.drawImage(image, left + 360 * f * step, top, 360 * f, 180 * f);
    const x = (u) => w / 2 + f * wrap(u - state.lng),
      y = (v) => h / 2 - f * (v - state.lat);
    const grid = state.zoom > 5 ? 5 : state.zoom > 2 ? 10 : 30;
    ctx.strokeStyle = "#a7d9ff20";
    ctx.lineWidth = 0.65;
    ctx.beginPath();
    for (let lon = -180; lon < 180; lon += grid) {
      ctx.moveTo(x(lon), 0);
      ctx.lineTo(x(lon), h);
    }
    for (let lat = -90; lat < 90; lat += grid) {
      ctx.moveTo(0, y(lat));
      ctx.lineTo(w, y(lat));
    }
    ctx.stroke();
    ctx.textAlign = "center";
    ctx.font = "bold 10px Inter, sans-serif";
    ctx.letterSpacing = "1.5px";
    ctx.fillStyle = "#e4f2ffbe";
    ctx.shadowBlur = 4;
    ctx.shadowColor = "#001432";
    const placed = [];
    for (const [u, v, text] of state.zoom > 2.25 ? countries : labels) {
      const px = x(u),
        py = y(v);
      if (
        px < 28 ||
        px > w - 28 ||
        py < 20 ||
        py > h - 18 ||
        placed.some(
          ([a, b]) => Math.abs(a - px) < 115 && Math.abs(b - py) < 24,
        ) ||
        marks.some(
          ({ asset: { site: s } }) =>
            Math.abs(x(s.lng) - px) < 95 && Math.abs(y(s.lat) - py) < 50,
        )
      )
        continue;
      ctx.fillText(text, px, py);
      placed.push([px, py]);
    }
    ctx.shadowBlur = 0;
    for (const {
      el,
      asset: { site: s },
    } of marks) {
      const px = x(s.lng),
        py = y(s.lat);
      el.style.left = px + "px";
      el.style.top = py + "px";
      el.hidden = px < 0 || py < 0 || px > w || py > h;
    }
    legend.textContent = coordinates(state.lat, state.lng);
  }
  function zoom(delta) {
    state.zoom = clamp(state.zoom * delta, 1, 13);
    paint();
  }
  root.querySelector("[data-plus]").onclick = () => zoom(1.5);
  root.querySelector("[data-minus]").onclick = () => zoom(1 / 1.5);
  root.querySelector("[data-home]").onclick = () => {
    reset();
    paint();
  };
  canvas.onpointerdown = (e) => {
    canvas.setPointerCapture(e.pointerId);
    drag = { x: e.clientX, y: e.clientY, lng: state.lng, lat: state.lat };
  };
  canvas.onpointermove = (e) => {
    if (!drag) return;
    state.lng = drag.lng - (e.clientX - drag.x) / f;
    state.lat = drag.lat + (e.clientY - drag.y) / f;
    paint();
  };
  canvas.onlostpointercapture = () => (drag = null);
  canvas.ondblclick = () => zoom(1.5);
  canvas.onwheel = (e) => {
    if (e.ctrlKey || e.metaKey) {
      e.preventDefault();
      zoom(e.deltaY < 0 ? 1.15 : 1 / 1.15);
    }
  };
  canvas.onkeydown = (e) => {
    if (e.key === "+" || e.key === "=") zoom(1.5);
    if (e.key === "-") zoom(1 / 1.5);
    if (!e.key.startsWith("Arrow")) return;
    e.preventDefault();
    state.lng +=
      ((Number(e.key === "ArrowRight") - Number(e.key === "ArrowLeft")) * 45) /
      f;
    state.lat +=
      ((Number(e.key === "ArrowUp") - Number(e.key === "ArrowDown")) * 45) / f;
    paint();
  };
  const observer = new ResizeObserver(paint);
  observer.observe(canvas);
  image
    .decode()
    .then(paint)
    .catch(() => {});
  paint();
  return () => observer.disconnect();
}
