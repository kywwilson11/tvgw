/* tvgw diagram connectors. No dependencies. build.py inlines this file into each figure.

   Markup, inside a .stage:
     <div class="wire accent" data-from="tv@r" data-to="pi@l:-24" data-label-at="above">
       every packet<span class="sub">secondary line</span>
     </div>

   data-from / data-to   "<data-id>@<side>[:<offset>]". side is t, r, b or l; offset moves the point
                         along that side in px from its middle (positive is right or down).
                         "@<x>,<y>" is a bare point in stage px.
   data-via              "x,y x,y": corner points for a route the default cannot express.
   data-align="from"     end on the start's line (a straight wire into a taller or wider node).
   data-mid              x (horizontal-horizontal) or y (vertical-vertical) of the middle leg.
   data-draw="none"      draw nothing, only place the label: a second label for the same route.
   data-start            "dot" draws an origin dot. data-end: "arrow" (default), "none", "stop", "dot".
   data-label-seg        which straight segment holds the label (default: the longest).
   data-label-t          where along it, 0..1 (default 0.5).
   data-label-at         "on" (knocked out of the line, default), "above", "below", "left", "right".
   data-label-dx/-dy     nudges in px.
   Classes on .wire      accent | strong | dashed | stop (stroke style), and are copied to the label.
   Every number is in stage px; keep them on the 8 px grid.

   An accent wire is drawn three times: a blurred halo, the body, and a thin hot core.

   Many things sent at once, some of them refused, are strands:
     <div class="strands" data-from="tv@r" data-to="gw@l" data-refused="6" data-through="3"></div>
   They leave data-from, fan out to data-spread px (default 72) and run level to data-to, where the
   refused ones end in a bead data-stop px short of it (default 12) and the others gather to its point.
   Their number is a picture of "many", never a count: say the count in words.

   After drawing, overlaps() counts what collides and writes the count to <html data-overlaps>, with
   what collided in data-overlap-list, for build.py's check(): two boxes of BOXED that intersect, or a
   drawn wire or .cable that runs through a box of BOXED. A wire may run through its own label (and a
   label of another .wire on the same route), and nothing is checked against art: wires start on it
   and cables plug into it. */
(function () {
  "use strict";
  var NS = "http://www.w3.org/2000/svg";
  var RADIUS = 18, HEAD_L = 10, HEAD_W = 5.25, GAP = 10;
  var LAND = 4; /* an arrow stops this short of the edge it points at, its own rounding included */
  var BOXED = ".wire-label, .card, .brief, .term, .tile-text, .art-caption, .tbl, .legend, .marker-label, .note, .tl-time, .headline, .lede, .stat";
  var INSET = 2, STEP = 4; /* boxes shrink by INSET px, so touching is not colliding; paths are sampled every STEP px */

  function box(stage, el) {
    var s = stage.getBoundingClientRect(), r = el.getBoundingClientRect();
    return { x: r.left - s.left, y: r.top - s.top, w: r.width, h: r.height };
  }

  function point(stage, spec) {
    var at = spec.split("@");
    if (at[0] === "") {
      var xy = at[1].split(",");
      return { x: +xy[0], y: +xy[1], side: null };
    }
    var el = stage.querySelector('[data-id="' + at[0] + '"]');
    if (!el) throw new Error("wires: no element with data-id=" + at[0]);
    var b = box(stage, el);
    var parts = (at[1] || "r").split(":"), side = parts[0], off = +(parts[1] || 0);
    if (side === "t") return { x: b.x + b.w / 2 + off, y: b.y, side: side };
    if (side === "b") return { x: b.x + b.w / 2 + off, y: b.y + b.h, side: side };
    if (side === "l") return { x: b.x, y: b.y + b.h / 2 + off, side: side };
    return { x: b.x + b.w, y: b.y + b.h / 2 + off, side: "r" };
  }

  var horiz = function (s) { return s === "l" || s === "r"; };

  function route(a, b, w) {
    if (w.dataset.via) {
      var via = w.dataset.via.trim().split(/\s+/).map(function (p) {
        var xy = p.split(","); return { x: +xy[0], y: +xy[1] };
      });
      return [a].concat(via, [b]);
    }
    var mid = w.dataset.mid;
    /* data-align="from": keep the route straight by moving the end onto the start's line. */
    if (w.dataset.align === "from") { if (horiz(a.side)) b.y = a.y; else b.x = a.x; }
    if (horiz(a.side) && horiz(b.side)) {
      if (Math.abs(a.y - b.y) < 0.5) return [a, { x: b.x, y: a.y }];
      var mx = mid !== undefined ? +mid : (a.x + b.x) / 2;
      return [a, { x: mx, y: a.y }, { x: mx, y: b.y }, b];
    }
    if (!horiz(a.side) && !horiz(b.side)) {
      if (Math.abs(a.x - b.x) < 0.5) return [a, { x: a.x, y: b.y }];
      var my = mid !== undefined ? +mid : (a.y + b.y) / 2;
      return [a, { x: a.x, y: my }, { x: b.x, y: my }, b];
    }
    if (horiz(a.side)) return [a, { x: b.x, y: a.y }, b];
    return [a, { x: a.x, y: b.y }, b];
  }

  function dir(p, q) {
    var dx = q.x - p.x, dy = q.y - p.y, l = Math.hypot(dx, dy) || 1;
    return { x: dx / l, y: dy / l, l: l };
  }

  /* Polyline to a path with rounded corners. */
  function pathD(pts) {
    var d = "M" + pts[0].x + " " + pts[0].y;
    for (var i = 1; i < pts.length - 1; i++) {
      var p = pts[i - 1], c = pts[i], n = pts[i + 1];
      var d1 = dir(p, c), d2 = dir(c, n);
      var r = Math.min(RADIUS, d1.l / 2, d2.l / 2);
      d += " L" + (c.x - d1.x * r) + " " + (c.y - d1.y * r);
      d += " Q" + c.x + " " + c.y + " " + (c.x + d2.x * r) + " " + (c.y + d2.y * r);
    }
    var last = pts[pts.length - 1];
    return d + " L" + last.x + " " + last.y;
  }

  function el(name, attrs, parent) {
    var e = document.createElementNS(NS, name);
    for (var k in attrs) e.setAttribute(k, attrs[k]);
    parent.appendChild(e);
    return e;
  }

  /* Strands from a to b. Each is one S-curve; the order down the fan puts the ones let through at its middle. */
  function strands(svg, a, b, spec) {
    var refused = +(spec.refused || 6), through = +(spec.through || 0), n = refused + through;
    var spread = +(spec.spread || 72), stop = +(spec.stop || 12), first = Math.floor(refused / 2);
    var x0 = a.x, x1 = b.x, run = x1 - x0;
    for (var i = 0; i < n; i++) {
      var open = i >= first && i < first + through;
      var at = n > 1 ? i / (n - 1) - 0.5 : 0;
      var y0 = a.y + at * spread * 0.3, y1 = open ? b.y : b.y + at * spread;
      var end = open ? x1 : x1 - stop;
      var d = "M" + x0 + " " + y0 + " C" + (x0 + run * 0.42) + " " + y0 + " " + (x0 + run * 0.4) + " " + y1 + " " + (x0 + run * 0.78) + " " + y1 + " L" + end + " " + y1;
      var id = "strand-" + (strands.count = (strands.count || 0) + 1);
      var grad = el("linearGradient", { id: id, gradientUnits: "userSpaceOnUse", x1: x0, y1: 0, x2: end, y2: 0 }, svg);
      [[0, 0.15], [0.45, 0.8], [1, 1]].forEach(function (st) {
        el("stop", { offset: st[0], style: "stop-color:var(" + (open ? "--accent" : "--stop") + ");stop-opacity:" + st[1] }, grad);
      });
      if (open) el("path", { d: d, class: "strand halo" }, svg);
      el("path", { d: d, class: "strand", style: "stroke:url(#" + id + ")" }, svg);
      if (!open) {
        el("circle", { cx: end, cy: y1, r: 8, class: "bead-halo" }, svg);
        el("circle", { cx: end, cy: y1, r: 4, class: "bead" }, svg);
      }
    }
  }

  function draw(stage) {
    var svg = stage.querySelector(":scope > svg.wires");
    if (!svg) {
      svg = document.createElementNS(NS, "svg");
      svg.setAttribute("class", "wires");
      svg.setAttribute("aria-hidden", "true");
      stage.insertBefore(svg, stage.firstChild);
    }
    while (svg.firstChild) svg.removeChild(svg.firstChild);

    stage.querySelectorAll(".strands").forEach(function (f) {
      strands(svg, point(stage, f.dataset.from), point(stage, f.dataset.to), f.dataset);
    });
    stage.querySelectorAll(".wire").forEach(function (w) {
      var kinds = ["accent", "strong", "dashed", "stop"].filter(function (k) { return w.classList.contains(k); });
      var cls = kinds.join(" ");
      var a = point(stage, w.dataset.from), b = point(stage, w.dataset.to);
      /* A bare point takes the side facing the other end. */
      var across = Math.abs(b.x - a.x) >= Math.abs(b.y - a.y);
      if (!a.side) a.side = across ? (b.x > a.x ? "r" : "l") : (b.y > a.y ? "b" : "t");
      if (!b.side) b.side = across ? (b.x > a.x ? "l" : "r") : (b.y > a.y ? "t" : "b");
      var pts = route(a, b, w).filter(function (p, i, all) {
        return i === 0 || Math.abs(p.x - all[i - 1].x) > 0.5 || Math.abs(p.y - all[i - 1].y) > 0.5;
      });
      var end = w.dataset.end || (w.classList.contains("stop") ? "stop" : "arrow");

      /* Shorten the last leg so the arrowhead's tip lands exactly on the target edge. */
      var tail = dir(pts[pts.length - 2], pts[pts.length - 1]);
      var tip = pts[pts.length - 1];
      var drawn = pts.slice();
      if (end === "arrow") drawn[drawn.length - 1] = { x: tip.x - tail.x * (LAND + HEAD_L - 1), y: tip.y - tail.y * (LAND + HEAD_L - 1) };
      if (end === "stop") drawn[drawn.length - 1] = { x: tip.x - tail.x * GAP, y: tip.y - tail.y * GAP };
      var ghost = w.dataset.draw === "none";
      var key = w.dataset.from + "|" + w.dataset.to;
      var lit = w.classList.contains("accent");
      if (!ghost) {
        if (lit) el("path", { d: pathD(drawn), class: "halo" }, svg);
        el("path", { d: pathD(drawn), class: "w " + cls }, svg).dataset.route = key;
        if (lit) el("path", { d: pathD(drawn), class: "core" }, svg);
      }

      if (ghost) { /* a second label on a wire drawn by another .wire */ }
      else if (end === "arrow") {
        var hx = tip.x - tail.x * LAND, hy = tip.y - tail.y * LAND;
        var bx = hx - tail.x * HEAD_L, by = hy - tail.y * HEAD_L;
        el("path", {
          d: "M" + hx + " " + hy + " L" + (bx - tail.y * HEAD_W) + " " + (by + tail.x * HEAD_W) +
             " L" + (bx + tail.y * HEAD_W) + " " + (by - tail.x * HEAD_W) + " Z",
          class: "head " + cls
        }, svg);
      } else if (end === "stop") {
        var sx = tip.x - tail.x * GAP, sy = tip.y - tail.y * GAP;
        el("path", {
          d: "M" + (sx - tail.y * 8) + " " + (sy + tail.x * 8) + " L" + (sx + tail.y * 8) + " " + (sy - tail.x * 8),
          class: "head stop"
        }, svg);
      }
      if (end === "dot") {
        el("circle", { cx: tip.x, cy: tip.y, r: 4.5, class: "dot " + cls }, svg);
      }
      if (w.dataset.start === "dot") {
        el("circle", { cx: a.x, cy: a.y, r: 4.5, class: "dot " + cls }, svg);
      }

      /* The label */
      var label = w.querySelector(".wire-label");
      if (!label && w.childNodes.length) {
        label = document.createElement("div");
        label.className = "wire-label";
        while (w.firstChild) label.appendChild(w.firstChild);
        stage.appendChild(label);
        w._label = label;
      }
      label = w._label || label;
      if (!label) return;
      label.dataset.route = key;
      kinds.forEach(function (k) { if (k === "accent" || k === "stop") label.classList.add(k); });

      var segs = [];
      for (var i = 0; i < pts.length - 1; i++) segs.push({ p: pts[i], q: pts[i + 1], l: dir(pts[i], pts[i + 1]).l });
      var si = w.dataset.labelSeg !== undefined ? +w.dataset.labelSeg : segs.reduce(function (m, s, i) { return s.l > segs[m].l ? i : m; }, 0);
      var seg = segs[Math.min(si, segs.length - 1)];
      var t = w.dataset.labelT !== undefined ? +w.dataset.labelT : 0.5;
      var cx = seg.p.x + (seg.q.x - seg.p.x) * t, cy = seg.p.y + (seg.q.y - seg.p.y) * t;
      var at = w.dataset.labelAt || "on";
      label.classList.add(at === "on" ? "on" : "off");
      if (at === "on" || at === "above" || at === "below") label.classList.add(label.classList.contains("right") ? "right" : "center");
      var lw = label.offsetWidth, lh = label.offsetHeight, x, y;
      if (at === "on") { x = cx - lw / 2; y = cy - lh / 2; }
      else if (at === "above") { x = cx - lw / 2; y = cy - lh - 8; }
      else if (at === "below") { x = cx - lw / 2; y = cy + 8; }
      else if (at === "left") { x = cx - lw - 12; y = cy - lh / 2; }
      else { x = cx + 12; y = cy - lh / 2; }
      x += +(w.dataset.labelDx || 0); y += +(w.dataset.labelDy || 0);
      label.style.left = Math.round(x) + "px";
      label.style.top = Math.round(y) + "px";
    });
  }

  function name(e) {
    var cls = (e.getAttribute("class") || "").split(/\s+/)[0];
    return cls + " '" + (e.innerText || e.textContent || "").replace(/\s+/g, " ").trim().slice(0, 32) + "'";
  }

  /* Every collision on one stage, as "a x b" strings. */
  function overlaps(stage) {
    var s = stage.getBoundingClientRect(), found = [];
    var boxes = [].slice.call(stage.querySelectorAll(BOXED)).map(function (e) {
      var r = e.getBoundingClientRect();
      return { el: e, x: r.left - s.left + INSET, y: r.top - s.top + INSET, w: r.width - 2 * INSET, h: r.height - 2 * INSET };
    }).filter(function (b) { return b.w > 0 && b.h > 0; });
    for (var i = 0; i < boxes.length; i++) {
      for (var j = i + 1; j < boxes.length; j++) {
        var a = boxes[i], b = boxes[j];
        if (a.el.contains(b.el) || b.el.contains(a.el)) continue;
        if (a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h) found.push(name(a.el) + " x " + name(b.el));
      }
    }
    var paths = [].slice.call(stage.querySelectorAll("svg.wires path.w, svg.art .cable"));
    paths.forEach(function (p) {
      var m = p.getScreenCTM(), len = p.getTotalLength(), hit = {};
      for (var d = 0; d <= len; d += STEP) {
        var q = p.getPointAtLength(d), x = m.a * q.x + m.c * q.y + m.e - s.left, y = m.b * q.x + m.d * q.y + m.f - s.top;
        boxes.forEach(function (b, k) {
          if (hit[k] || (p.dataset.route && b.el.dataset.route === p.dataset.route)) return;
          if (x > b.x && x < b.x + b.w && y > b.y && y < b.y + b.h) {
            hit[k] = true;
            found.push((p.classList.contains("cable") ? "cable" : "wire " + p.dataset.route) + " x " + name(b.el));
          }
        });
      }
    });
    return found;
  }

  function drawAll() {
    var found = [];
    document.querySelectorAll(".stage").forEach(function (stage) { draw(stage); found = found.concat(overlaps(stage)); });
    document.documentElement.dataset.overlaps = String(found.length);
    document.documentElement.dataset.overlapList = found.join("; ");
    document.documentElement.dataset.wired = "1";
  }

  /* Theme from the URL: #dark or #light forces it; #render hides captions for the PNG; #social
     lets the scene fill a page wider than the panel. */
  var h = location.hash;
  if (/dark/.test(h)) document.documentElement.dataset.theme = "dark";
  if (/light/.test(h)) document.documentElement.dataset.theme = "light";
  if (/render/.test(h)) document.addEventListener("DOMContentLoaded", function () { document.body.classList.add("render"); });
  if (/social/.test(h)) document.addEventListener("DOMContentLoaded", function () { document.body.classList.add("social"); });

  var go = function () { (document.fonts && document.fonts.ready ? document.fonts.ready : Promise.resolve()).then(drawAll); };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", go); else go();
  window.tvgwWires = { draw: draw, drawAll: drawAll, overlaps: overlaps };
})();
