var canvassize = 640;
var canvas;
var ctx;
var image;

var density;
var maxdensity = 0;
var totalpoints = 0;

// Zustand des laufenden Punktes
var px;
var py;
var pz;

// Sichtfenster in Weltkoordinaten
var minx;
var maxx;
var miny;
var maxy;

var running = true;

// Je Typ: Parameter mit Grenzen sowie Vorlagen
var kinds = {
    clifford: {
        names: ['a', 'b', 'c', 'd'],
        min: -3, max: 3, step: 0.01,
        presets: {
            'Schmetterling': [-1.4, 1.6, 1.0, 0.7],
            'Seidenband': [-1.7, 1.3, -0.1, -1.21],
            'Koralle': [1.5, -1.8, 1.6, 0.9],
            'Wirbel': [-1.8, -2.0, -0.5, -0.9]
        },
        perframe: 150000
    },
    dejong: {
        names: ['a', 'b', 'c', 'd'],
        min: -3, max: 3, step: 0.01,
        presets: {
            'Blüte': [1.4, -2.3, 2.4, -2.1],
            'Spitze': [-2.0, -2.0, -1.2, 2.0],
            'Schleier': [2.01, -2.53, 1.61, -0.33],
            'Kristall': [-2.24, 0.43, -0.65, -2.43]
        },
        perframe: 150000
    },
    roessler: {
        names: ['a', 'b', 'c'],
        min: 0.05, max: 10, step: 0.05,
        presets: {
            'Klassisch': [0.2, 0.2, 5.7],
            'Periode 2': [0.2, 0.2, 3.5],
            'Band': [0.1, 0.1, 14]
        },
        perframe: 30000
    }
};

var kind = 'clifford';
var params = [];

var palettes = {
    fire: [[0, 0, 0], [60, 8, 4], [160, 30, 10], [255, 120, 20], [255, 220, 120], [255, 255, 245]],
    ice: [[0, 0, 0], [6, 20, 60], [20, 80, 160], [60, 190, 230], [190, 245, 255], [255, 255, 255]],
    neon: [[0, 0, 0], [40, 10, 80], [150, 30, 190], [255, 60, 170], [46, 230, 166], [240, 255, 250]]
};
var lut;

function initialize() {
    canvas = document.getElementById('chaoscanvas');
    canvas.width = canvassize;
    canvas.height = canvassize;
    ctx = canvas.getContext('2d');
    image = ctx.createImageData(canvassize, canvassize);

    document.getElementById('start').onclick = startbuttonHandler;
    document.getElementById('clear').onclick = resetsimulation;
    document.getElementById('random').onclick = randomparams;
    document.getElementById('kind').onchange = function () {
        kind = this.value;
        buildpresets();
        buildparams();
        resetsimulation();
    };
    document.getElementById('preset').onchange = function () {
        params = kinds[kind].presets[this.value].slice();
        buildparams();
        resetsimulation();
    };
    document.getElementById('palette').onchange = function () {
        buildlut(this.value);
        render();
    };

    buildlut('fire');
    buildpresets();
    buildparams();
    resetsimulation();
    animate();
}

function buildlut(name) {
    var stops = palettes[name];
    lut = new Uint8ClampedArray(256 * 3);
    for (var i = 0; i < 256; i++) {
        var t = i / 255 * (stops.length - 1);
        var k = Math.min(Math.floor(t), stops.length - 2);
        var f = t - k;
        for (var c = 0; c < 3; c++) {
            lut[i * 3 + c] = stops[k][c] + (stops[k + 1][c] - stops[k][c]) * f;
        }
    }
}

function buildpresets() {
    var select = document.getElementById('preset');
    select.innerHTML = '';
    var names = Object.keys(kinds[kind].presets);
    names.forEach(function (name) {
        var option = document.createElement('option');
        option.value = name;
        option.textContent = name;
        select.appendChild(option);
    });
    params = kinds[kind].presets[names[0]].slice();
}

function buildparams() {
    var box = document.getElementById('params');
    box.innerHTML = '';
    var def = kinds[kind];
    def.names.forEach(function (name, i) {
        var label = document.createElement('label');
        var span = document.createElement('span');
        span.textContent = params[i].toFixed(2);
        label.appendChild(document.createTextNode(name + ': '));
        label.appendChild(span);
        var input = document.createElement('input');
        input.type = 'range';
        input.min = def.min;
        input.max = def.max;
        input.step = def.step;
        input.value = params[i];
        input.oninput = function () {
            params[i] = parseFloat(this.value);
            span.textContent = params[i].toFixed(2);
            resetsimulation();
        };
        label.appendChild(input);
        box.appendChild(label);
    });
}

function randomparams() {
    var def = kinds[kind];
    if (kind === 'roessler') {
        params = [0.1 + Math.random() * 0.3, 0.1 + Math.random() * 0.3, 3 + Math.random() * 11];
    } else {
        params = def.names.map(function () {
            return Math.round((Math.random() * 5 - 2.5) * 100) / 100;
        });
    }
    buildparams();
    resetsimulation();
}

// ---------- Iteration ----------

function next() {
    var a = params[0];
    var b = params[1];
    var c = params[2];
    var d = params[3];
    var x = px;
    var y = py;
    if (kind === 'clifford') {
        px = Math.sin(a * y) + c * Math.cos(a * x);
        py = Math.sin(b * x) + d * Math.cos(b * y);
    } else if (kind === 'dejong') {
        px = Math.sin(a * y) - Math.cos(b * x);
        py = Math.sin(c * x) - Math.cos(d * y);
    } else {
        // Rössler, Runge-Kutta 4. Ordnung, Projektion auf die x-y-Ebene
        var s = rk4roessler([x, y, pz]);
        px = s[0];
        py = s[1];
        pz = s[2];
    }
}

function roesslerderivative(s) {
    return [
        -s[1] - s[2],
        s[0] + params[0] * s[1],
        params[1] + s[2] * (s[0] - params[2])
    ];
}

function rk4roessler(s) {
    var h = 0.03;
    var k1 = roesslerderivative(s);
    var k2 = roesslerderivative([s[0] + k1[0] * h / 2, s[1] + k1[1] * h / 2, s[2] + k1[2] * h / 2]);
    var k3 = roesslerderivative([s[0] + k2[0] * h / 2, s[1] + k2[1] * h / 2, s[2] + k2[2] * h / 2]);
    var k4 = roesslerderivative([s[0] + k3[0] * h, s[1] + k3[1] * h, s[2] + k3[2] * h]);
    return [
        s[0] + h / 6 * (k1[0] + 2 * k2[0] + 2 * k3[0] + k4[0]),
        s[1] + h / 6 * (k1[1] + 2 * k2[1] + 2 * k3[1] + k4[1]),
        s[2] + h / 6 * (k1[2] + 2 * k2[2] + 2 * k3[2] + k4[2])
    ];
}

function resetsimulation() {
    density = new Uint32Array(canvassize * canvassize);
    maxdensity = 0;
    totalpoints = 0;
    px = 0.1;
    py = 0.1;
    pz = 0.1;

    // Einlaufphase, dann Sichtfenster aus einer Stichprobe bestimmen
    var warmup = kind === 'roessler' ? 5000 : 100;
    for (var i = 0; i < warmup; i++) next();
    minx = miny = Infinity;
    maxx = maxy = -Infinity;
    var sample = kind === 'roessler' ? 20000 : 5000;
    for (var j = 0; j < sample; j++) {
        next();
        if (!isFinite(px) || !isFinite(py)) break;
        minx = Math.min(minx, px);
        maxx = Math.max(maxx, px);
        miny = Math.min(miny, py);
        maxy = Math.max(maxy, py);
    }
    if (!isFinite(minx + maxx + miny + maxy) || maxx - minx < 1e-6 || maxy - miny < 1e-6) {
        minx = miny = -1;
        maxx = maxy = 1;
    }
    // Quadratisch und mit Rand
    var cx = (minx + maxx) / 2;
    var cy = (miny + maxy) / 2;
    var half = Math.max(maxx - minx, maxy - miny) / 2 * 1.08;
    minx = cx - half;
    maxx = cx + half;
    miny = cy - half;
    maxy = cy + half;
    render();
}

function accumulate(count) {
    var scale = canvassize / (maxx - minx);
    var added = 0;
    for (var i = 0; i < count; i++) {
        next();
        var ix = Math.floor((px - minx) * scale);
        var iy = Math.floor((py - miny) * scale);
        if (ix < 0 || ix >= canvassize || iy < 0 || iy >= canvassize) continue;
        var idx = iy * canvassize + ix;
        var v = ++density[idx];
        if (v > maxdensity) maxdensity = v;
        added++;
    }
    totalpoints += added;
}

// Logarithmische Dichte-Färbung
function render() {
    var data = image.data;
    var norm = maxdensity > 0 ? 255 / Math.log(1 + maxdensity) : 0;
    for (var i = 0; i < density.length; i++) {
        var li = density[i] === 0 ? 0 : Math.floor(Math.log(1 + density[i]) * norm);
        var o = i * 4;
        data[o] = lut[li * 3];
        data[o + 1] = lut[li * 3 + 1];
        data[o + 2] = lut[li * 3 + 2];
        data[o + 3] = 255;
    }
    ctx.putImageData(image, 0, 0);
    document.getElementById('info').textContent =
        "Punkte: " + totalpoints.toLocaleString('de-DE') + " | maximale Dichte: " + maxdensity;
}

var maxpoints = 30000000;

function animate() {
    if (running && totalpoints < maxpoints) {
        accumulate(kinds[kind].perframe);
        render();
    }
    requestAnimationFrame(animate);
}

function startbuttonHandler() {
    running = !running;
    this.innerHTML = running ? "Pause" : "Weiter";
}

window.onload = initialize;
