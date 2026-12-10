/**
 * SANOVA WMS — Real ISO-Compliant Scannable QR Code (ISO/IEC 18004) & Code-128B Barcode (ISO/IEC 15417)
 * Zero external dependencies — works offline, in browser preview, and in print popups.
 */
(function (global) {
    'use strict';

    // =========================================================================
    // 1. CODE-128B BARCODE ENCODER (ISO/IEC 15417)
    // =========================================================================
    const CODE128_PATTERNS = [
        '212222','222122','222221','121223','121322','131222','122213','122312','132212','221213',
        '221312','231212','112232','122132','122231','113222','123122','123221','223211','221132',
        '221231','213212','223112','312131','311222','321122','321221','312212','322112','322211',
        '212123','212321','232121','111323','131123','131321','112313','132113','132311','211313',
        '231113','231311','112133','112331','132131','113123','113321','133121','313121','211331',
        '231131','213113','213311','213131','311123','311321','331121','312113','312311','332111',
        '314111','221411','431111','111224','111422','121124','121421','141122','141221','112214',
        '112412','122114','122411','142112','142211','241211','221114','413111','241112','134111',
        '111242','121142','121241','114212','124112','124211','411212','421112','421211','212141',
        '214121','412121','111143','111341','131141','114113','114311','411113','411311','113141',
        '114131','311141','411131','211412','211214','211232','2331112'
    ];

    function sanitizeCode128Text(text) {
        return String(text || '')
            .normalize('NFD')
            .replace(/[\u0300-\u036f]/g, '')
            .replace(/[^\x20-\x7E]/g, '')
            .trim() || 'SANOVA';
    }

    function encodeCode128B(text) {
        const clean = sanitizeCode128Text(text);
        const codes = [104]; // Start Code B
        let checksum = 104;
        for (let i = 0; i < clean.length; i++) {
            const val = clean.charCodeAt(i) - 32;
            codes.push(val);
            checksum += val * (i + 1);
        }
        codes.push(checksum % 103);
        codes.push(106); // Stop pattern (13 modules)
        return { text: clean, codes, patterns: codes.map(c => CODE128_PATTERNS[c]) };
    }

    function renderBarcodeSvg(text, opts) {
        const o = opts || {};
        const height = Number(o.height || 44);
        const quietModules = Number(o.quietModules || 10);
        const showText = o.showText !== false;
        const enc = encodeCode128B(text);

        let x = quietModules;
        const rects = [];
        for (let p = 0; p < enc.patterns.length; p++) {
            const pat = enc.patterns[p];
            for (let i = 0; i < pat.length; i++) {
                const w = Number(pat[i]);
                if (i % 2 === 0) {
                    rects.push(`<rect x="${x}" y="2" width="${w}" height="${height}" fill="#000000"/>`);
                }
                x += w;
            }
        }
        const totalW = x + quietModules;
        const totalH = showText ? height + 16 : height + 4;
        const safeText = enc.text.replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
        const labelEl = showText
            ? `<text x="${(totalW / 2).toFixed(1)}" y="${height + 13}" text-anchor="middle" font-family="monospace" font-size="10" font-weight="700" fill="#0f172a">${safeText}</text>`
            : '';

        return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${totalW} ${totalH}" shape-rendering="crispEdges" role="img" aria-label="Barcode ${safeText}"><rect x="0" y="0" width="${totalW}" height="${totalH}" fill="#ffffff"/>${rects.join('')}${labelEl}</svg>`;
    }

    // =========================================================================
    // 2. QR CODE ENCODER (ISO/IEC 18004 — BYTE MODE, ECC LEVEL M, VERSIONS 1..12)
    // =========================================================================
    const GF_EXP = new Uint8Array(512);
    const GF_LOG = new Uint8Array(256);
    (function initGalois() {
        let x = 1;
        for (let i = 0; i < 255; i++) {
            GF_EXP[i] = x;
            GF_LOG[x] = i;
            x <<= 1;
            if (x & 0x100) x ^= 0x11d;
        }
        for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
    })();

    function gfMul(a, b) {
        return (a === 0 || b === 0) ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]];
    }

    function rsGeneratorPoly(ecCount) {
        let poly = [1];
        for (let i = 0; i < ecCount; i++) {
            const next = new Array(poly.length + 1).fill(0);
            const root = GF_EXP[i];
            for (let j = 0; j < poly.length; j++) {
                next[j] ^= poly[j];
                next[j + 1] ^= gfMul(poly[j], root);
            }
            poly = next;
        }
        return poly;
    }

    function rsRemainder(dataBytes, ecCount) {
        const gen = rsGeneratorPoly(ecCount);
        const rem = new Array(ecCount).fill(0);
        for (let i = 0; i < dataBytes.length; i++) {
            const factor = dataBytes[i] ^ rem.shift();
            rem.push(0);
            if (factor !== 0) {
                for (let j = 0; j < ecCount; j++) {
                    rem[j] ^= gfMul(gen[j + 1], factor);
                }
            }
        }
        return rem;
    }

    // ISO/IEC 18004 Table 9 — ECC Level M for Versions 1..12:
    // [totalDataCodewords, ecPerBlock, g1Blocks, g1DataCW, g2Blocks, g2DataCW]
    const QR_M_SPECS = {
        1:  [16,  10, 1, 16, 0, 0],
        2:  [28,  16, 1, 28, 0, 0],
        3:  [44,  26, 1, 44, 0, 0],
        4:  [64,  18, 2, 32, 0, 0],
        5:  [86,  24, 2, 43, 0, 0],
        6:  [108, 16, 4, 27, 0, 0],
        7:  [124, 18, 4, 31, 0, 0],
        8:  [154, 22, 2, 38, 2, 39],
        9:  [182, 22, 3, 36, 2, 37],
        10: [216, 26, 4, 43, 1, 44],
        11: [254, 30, 1, 50, 4, 51],
        12: [290, 22, 6, 36, 2, 37]
    };

    const QR_ALIGN_CENTERS = {
        1:  [],
        2:  [6, 18],
        3:  [6, 22],
        4:  [6, 26],
        5:  [6, 30],
        6:  [6, 34],
        7:  [6, 22, 38],
        8:  [6, 24, 42],
        9:  [6, 26, 46],
        10: [6, 28, 50],
        11: [6, 30, 54],
        12: [6, 32, 58]
    };

    function utf8Bytes(str) {
        if (typeof TextEncoder !== 'undefined') {
            return Array.from(new TextEncoder().encode(str));
        }
        const out = [];
        for (let i = 0; i < str.length; i++) {
            let c = str.charCodeAt(i);
            if (c < 0x80) out.push(c);
            else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
            else out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
        }
        return out;
    }

    function chooseVersionM(byteLen) {
        for (let v = 1; v <= 12; v++) {
            const countBits = v <= 9 ? 8 : 16;
            const totalBits = QR_M_SPECS[v][0] * 8;
            if (4 + countBits + byteLen * 8 <= totalBits) return v;
        }
        return 12;
    }

    function buildCodewordsM(bytes, version) {
        const [totalDataCW, ecPerBlock, g1Count, g1Data, g2Count, g2Data] = QR_M_SPECS[version];
        const countBits = version <= 9 ? 8 : 16;
        const maxBytes = Math.floor((totalDataCW * 8 - 4 - countBits) / 8);
        const payload = bytes.slice(0, maxBytes);

        const bits = [];
        const pushBits = (val, len) => {
            for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
        };
        pushBits(0b0100, 4); // Byte mode
        pushBits(payload.length, countBits);
        for (let i = 0; i < payload.length; i++) pushBits(payload[i], 8);

        const totalDataBits = totalDataCW * 8;
        const termLen = Math.min(4, totalDataBits - bits.length);
        for (let i = 0; i < termLen; i++) bits.push(0);
        while (bits.length % 8 !== 0) bits.push(0);

        const dataCW = [];
        for (let i = 0; i < bits.length; i += 8) {
            let b = 0;
            for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
            dataCW.push(b);
        }
        const padBytes = [0xec, 0x11];
        let padIdx = 0;
        while (dataCW.length < totalDataCW) {
            dataCW.push(padBytes[padIdx % 2]);
            padIdx++;
        }

        // Split into RS blocks & interleave
        const dataBlocks = [];
        const ecBlocks = [];
        let offset = 0;
        for (let i = 0; i < g1Count; i++) {
            const blk = dataCW.slice(offset, offset + g1Data);
            offset += g1Data;
            dataBlocks.push(blk);
            ecBlocks.push(rsRemainder(blk, ecPerBlock));
        }
        for (let i = 0; i < g2Count; i++) {
            const blk = dataCW.slice(offset, offset + g2Data);
            offset += g2Data;
            dataBlocks.push(blk);
            ecBlocks.push(rsRemainder(blk, ecPerBlock));
        }

        const out = [];
        const maxDataLen = Math.max(g1Data, g2Data);
        for (let i = 0; i < maxDataLen; i++) {
            for (let b = 0; b < dataBlocks.length; b++) {
                if (i < dataBlocks[b].length) out.push(dataBlocks[b][i]);
            }
        }
        for (let i = 0; i < ecPerBlock; i++) {
            for (let b = 0; b < ecBlocks.length; b++) {
                out.push(ecBlocks[b][i]);
            }
        }
        return out;
    }

    function calcFormatBitsM(mask) {
        // Level M indicator = 00
        const data = (0b00 << 3) | (mask & 7);
        let rem = data << 10;
        const poly = 0x537;
        for (let i = 14; i >= 10; i--) {
            if ((rem >>> i) & 1) rem ^= poly << (i - 10);
        }
        return ((data << 10) | rem) ^ 0x5412;
    }

    function calcVersionBits(version) {
        let rem = version << 12;
        const poly = 0x1f25;
        for (let i = 17; i >= 12; i--) {
            if ((rem >>> i) & 1) rem ^= poly << (i - 12);
        }
        return (version << 12) | rem;
    }

    function maskPredicate(mask, r, c) {
        switch (mask) {
            case 0: return (r + c) % 2 === 0;
            case 1: return r % 2 === 0;
            case 2: return c % 3 === 0;
            case 3: return (r + c) % 3 === 0;
            case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
            case 5: return ((r * c) % 2 + (r * c) % 3) === 0;
            case 6: return (((r * c) % 2 + (r * c) % 3) % 2) === 0;
            case 7: return (((r + c) % 2 + (r * c) % 3) % 2) === 0;
            default: return false;
        }
    }

    function buildBaseMatrix(version) {
        const size = version * 4 + 17;
        const mod = Array.from({ length: size }, () => new Uint8Array(size));
        const isFunc = Array.from({ length: size }, () => new Uint8Array(size));

        const setFunc = (r, c, dark) => {
            if (r >= 0 && r < size && c >= 0 && c < size) {
                mod[r][c] = dark ? 1 : 0;
                isFunc[r][c] = 1;
            }
        };

        // Finder patterns + separators
        const drawFinder = (tr, tc) => {
            for (let dr = -1; dr <= 7; dr++) {
                for (let dc = -1; dc <= 7; dc++) {
                    const r = tr + dr, c = tc + dc;
                    if (r < 0 || r >= size || c < 0 || c >= size) continue;
                    const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
                    const dark = inOuter && (
                        dr === 0 || dr === 6 || dc === 0 || dc === 6 ||
                        (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4)
                    );
                    setFunc(r, c, dark);
                }
            }
        };
        drawFinder(0, 0);
        drawFinder(0, size - 7);
        drawFinder(size - 7, 0);

        // Timing patterns
        for (let i = 8; i < size - 8; i++) {
            setFunc(6, i, i % 2 === 0);
            setFunc(i, 6, i % 2 === 0);
        }

        // Alignment patterns (skip only the 3 corners overlapping finder patterns)
        const centers = QR_ALIGN_CENTERS[version] || [];
        const lastIdx = centers.length - 1;
        for (let i = 0; i < centers.length; i++) {
            for (let j = 0; j < centers.length; j++) {
                if ((i === 0 && j === 0) || (i === 0 && j === lastIdx) || (i === lastIdx && j === 0)) continue;
                const cr = centers[i], cc = centers[j];
                for (let dr = -2; dr <= 2; dr++) {
                    for (let dc = -2; dc <= 2; dc++) {
                        const dist = Math.max(Math.abs(dr), Math.abs(dc));
                        setFunc(cr + dr, cc + dc, dist !== 1);
                    }
                }
            }
        }

        // Reserve format info areas + Dark module
        for (let i = 0; i <= 8; i++) {
            if (!isFunc[8][i]) setFunc(8, i, false);
            if (!isFunc[i][8]) setFunc(i, 8, false);
        }
        for (let i = 0; i < 8; i++) {
            setFunc(8, size - 1 - i, false);
            setFunc(size - 1 - i, 8, false);
        }
        setFunc(4 * version + 9, 8, true); // Dark module

        // Version info (version >= 7)
        if (version >= 7) {
            const vbits = calcVersionBits(version);
            for (let i = 0; i < 18; i++) {
                const bit = ((vbits >>> i) & 1) === 1;
                const r = Math.floor(i / 3);
                const c = size - 11 + (i % 3);
                setFunc(r, c, bit);
                setFunc(c, r, bit);
            }
        }

        return { size, mod, isFunc };
    }

    function applyFormatBits(mod, size, mask) {
        const fmt = calcFormatBitsM(mask);
        // Copy 1: around top-left finder
        const tlCoords = [
            [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
            [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8]
        ];
        for (let i = 0; i < 15; i++) {
            const bit = (fmt >>> (14 - i)) & 1;
            const [r, c] = tlCoords[i];
            mod[r][c] = bit;
        }
        // Copy 2: bottom-left (bits 14..8) & top-right (bits 7..0)
        for (let i = 0; i < 7; i++) {
            mod[size - 1 - i][8] = (fmt >>> (14 - i)) & 1;
        }
        for (let i = 0; i < 8; i++) {
            mod[8][size - 8 + i] = (fmt >>> (7 - i)) & 1;
        }
    }

    function scoreMatrix(mod, size) {
        let penalty = 0;
        // N1: runs of 5+ same color in rows & cols
        for (let r = 0; r < size; r++) {
            let run = 1;
            for (let c = 1; c < size; c++) {
                if (mod[r][c] === mod[r][c - 1]) run++;
                else { if (run >= 5) penalty += 3 + (run - 5); run = 1; }
            }
            if (run >= 5) penalty += 3 + (run - 5);
        }
        for (let c = 0; c < size; c++) {
            let run = 1;
            for (let r = 1; r < size; r++) {
                if (mod[r][c] === mod[r - 1][c]) run++;
                else { if (run >= 5) penalty += 3 + (run - 5); run = 1; }
            }
            if (run >= 5) penalty += 3 + (run - 5);
        }
        // N2: 2x2 blocks
        for (let r = 0; r < size - 1; r++) {
            for (let c = 0; c < size - 1; c++) {
                const v = mod[r][c];
                if (v === mod[r][c + 1] && v === mod[r + 1][c] && v === mod[r + 1][c + 1]) penalty += 3;
            }
        }
        // N4: dark ratio
        let dark = 0;
        for (let r = 0; r < size; r++) for (let c = 0; c < size; c++) dark += mod[r][c];
        const ratio = Math.abs((dark * 100) / (size * size) - 50);
        penalty += Math.floor(ratio / 5) * 10;
        return penalty;
    }

    function encodeQrMatrix(text) {
        const bytes = utf8Bytes(String(text || 'SANOVA'));
        const version = chooseVersionM(bytes.length);
        const codewords = buildCodewordsM(bytes, version);
        const base = buildBaseMatrix(version);
        const { size, isFunc } = base;

        // Place data bits in ISO zigzag order
        const dataMod = base.mod.map(row => new Uint8Array(row));
        let bitIdx = 0;
        const totalBits = codewords.length * 8;
        let upward = true;
        for (let right = size - 1; right >= 1; right -= 2) {
            if (right === 6) right = 5; // Skip vertical timing column
            for (let step = 0; step < size; step++) {
                const r = upward ? (size - 1 - step) : step;
                for (let dx = 0; dx < 2; dx++) {
                    const c = right - dx;
                    if (!isFunc[r][c]) {
                        let bit = 0;
                        if (bitIdx < totalBits) {
                            bit = (codewords[bitIdx >> 3] >>> (7 - (bitIdx & 7))) & 1;
                            bitIdx++;
                        }
                        dataMod[r][c] = bit;
                    }
                }
            }
            upward = !upward;
        }

        // Evaluate all 8 masks and pick lowest penalty
        let bestMask = 0;
        let bestScore = Infinity;
        let bestMat = null;
        for (let m = 0; m < 8; m++) {
            const cand = dataMod.map((row, r) => {
                const out = new Uint8Array(row);
                for (let c = 0; c < size; c++) {
                    if (!isFunc[r][c] && maskPredicate(m, r, c)) out[c] ^= 1;
                }
                return out;
            });
            applyFormatBits(cand, size, m);
            const sc = scoreMatrix(cand, size);
            if (sc < bestScore) {
                bestScore = sc;
                bestMask = m;
                bestMat = cand;
            }
        }
        return { version, mask: bestMask, size, modules: bestMat };
    }

    function renderQrSvg(text, opts) {
        const o = opts || {};
        const quiet = Number(o.quietZone || 4); // ISO standard 4-module quiet zone
        const qr = encodeQrMatrix(text);
        const total = qr.size + quiet * 2;
        const paths = [];
        for (let r = 0; r < qr.size; r++) {
            let c = 0;
            while (c < qr.size) {
                if (qr.modules[r][c]) {
                    let run = 1;
                    while (c + run < qr.size && qr.modules[r][c + run]) run++;
                    paths.push(`M${c + quiet},${r + quiet}h${run}v1h-${run}z`);
                    c += run;
                } else {
                    c++;
                }
            }
        }
        const safeTitle = String(text || '').replace(/[&<>"']/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
        return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" shape-rendering="crispEdges" role="img" aria-label="QR Code"><title>${safeTitle}</title><rect x="0" y="0" width="${total}" height="${total}" fill="#ffffff"/><path d="${paths.join('')}" fill="#000000"/></svg>`;
    }

    // =========================================================================
    // 3. SANOVA WMS PAYLOAD BUILDER & SCAN PARSER
    // =========================================================================
    function asciiClean(s) {
        return String(s || '')
            .replace(/Đ/g, 'D').replace(/đ/g, 'd')
            .normalize('NFD')
            .replace(/[\u0300-\u036f]/g, '')
            .replace(/[^\x20-\x7E]/g, ' ')
            .replace(/\s+/g, ' ')
            .trim();
    }

    function buildBoxQrPayload(box, receipt, slotMeta) {
        const b = box || {};
        const r = receipt || {};
        const sm = slotMeta || b.slot_meta || {};
        const boxId = String(b.box_id || '').trim();
        const sku = String(b.sku || '').trim().toUpperCase();
        const prodName = asciiClean(b.product_name || sku);
        const qty = Number(b.quantity || 0);
        const slotCode = String(b.shelf_position_id || b.suggested_slot || r.suggested_slot || 'CHUA XEP KE').trim().toUpperCase();
        const rack = asciiClean(sm.rack_id || '');
        const floor = sm.floor_no ? String(sm.floor_no).padStart(2, '0') : '';
        const locDetail = (rack && floor) ? ` (Ke ${rack} - Tang ${floor})` : '';
        const recId = String(b.receipt_id || r.id || '').trim();

        return [
            'SANOVA WMS',
            `BOX: ${boxId}`,
            `SP: ${prodName} (${sku})`,
            `SL: ${qty} PCS`,
            `VI TRI: ${slotCode}${locDetail}`,
            `PHIEU: ${recId}`
        ].join('\n');
    }

    function parseScannedCode(raw) {
        const text = String(raw || '').trim();
        const result = { raw: text, boxId: '', slotCode: '', sku: '' };
        if (!text) return result;

        // 1. Multi-line SANOVA QR payload
        const mBox = text.match(/(?:^|\n)\s*BOX\s*:\s*([A-Za-z0-9\-_]+)/i);
        if (mBox) result.boxId = mBox[1].trim().toUpperCase();
        const mSlot = text.match(/(?:^|\n)\s*(?:VI\s*TRI|SLOT)\s*:\s*([A-Za-z0-9\-_]+)/i);
        if (mSlot) result.slotCode = mSlot[1].trim().toUpperCase();
        const mSku = text.match(/(?:^|\n)\s*(?:SKU|SP)\s*:.*?\(([A-Za-z0-9\-_]+)\)/i);
        if (mSku) result.sku = mSku[1].trim().toUpperCase();

        // 2. URL format (/staff/box-info/... or /q/...)
        if (!result.boxId && text.includes('/staff/box-info/')) {
            result.boxId = decodeURIComponent(text.split('/staff/box-info/').pop().trim()).toUpperCase();
        } else if (!result.boxId && text.includes('/q/')) {
            result.boxId = decodeURIComponent(text.split('/q/').pop().trim()).toUpperCase();
        }

        // 3. Direct Box ID / Barcode / internal_qr
        if (!result.boxId) {
            const mDirect = text.match(/(BOX-[A-Za-z0-9\-_]+|QR-SANOVA-[A-Za-z0-9\-_]+)/i);
            result.boxId = mDirect ? mDirect[1].trim().toUpperCase() : text.toUpperCase();
        }
        return result;
    }

    global.SanovaCodes = {
        encodeCode128B,
        renderBarcodeSvg,
        encodeQrMatrix,
        renderQrSvg,
        buildBoxQrPayload,
        parseScannedCode
    };
})(typeof window !== 'undefined' ? window : globalThis);
