import fs from 'fs'
import os from 'os'
import path from 'path'
import { pipeline } from 'stream/promises'
import { Readable } from 'stream'
import tarStream from 'tar-stream'
import { extractTar } from '../dist/index.js'

export const CANARY = 'ORIGINAL'
export const MARKER = '__ok__'

// Layout:
//   sandbox/canary.txt
//   sandbox/up/canary.txt
//   sandbox/up/root/{dest/, outside/canary.txt, evil.tar}
// The two spare levels catch escapes up to three levels above dest.
// Live bindings, assigned by setup().
export let sandbox, up, root, dest, outside, canary, canaries

export function setup() {
    sandbox = fs.mkdtempSync(path.join(os.tmpdir(), 'ctar-'))
    up = path.join(sandbox, 'up')
    root = path.join(up, 'root')
    dest = path.join(root, 'dest')
    outside = path.join(root, 'outside')
    canary = path.join(outside, 'canary.txt')
    canaries = [canary, path.join(up, 'canary.txt'), path.join(sandbox, 'canary.txt')]
    fs.mkdirSync(outside, { recursive: true })
    for (const c of canaries) fs.writeFileSync(c, CANARY)
}

// Mode-0 directories would block rmSync and readdir, so restore access first.
function unlockAll(dir) {
    let ents
    try {
        fs.chmodSync(dir, 0o700)
        ents = fs.readdirSync(dir, { withFileTypes: true })
    } catch { return }
    for (const d of ents) if (d.isDirectory()) unlockAll(path.join(dir, d.name))
}

export function teardown() {
    unlockAll(sandbox)
    fs.rmSync(sandbox, { recursive: true, force: true })
}

// Every archive starts with this benign entry. expectContained() requires it,
// so a test cannot pass only because extraction failed before it started.
const markerName = strip => 'm/'.repeat(strip) + MARKER

// Entries are tar-stream headers: { name, type, linkname?, data?, mode?, pax?, ... }.
// Note: tar-stream replaces mode 0 with its default; use rawEntry for mode 0.
async function buildTar(entries) {
    const pack = tarStream.pack()
    for (const { data, ...hdr } of entries) {
        if (hdr.type === 'file' || hdr.type === undefined) pack.entry({ ...hdr, type: 'file' }, data ?? 'PWNED')
        else pack.entry(hdr)
    }
    pack.finalize()
    return pipeToFile(pack)
}

async function pipeToFile(readable) {
    const file = path.join(root, 'evil.tar')
    await pipeline(readable, fs.createWriteStream(file))
    return file
}

// Rejecting or skipping is acceptable. Only the invariants matter.
// A hang is a failure.
async function run(tar, strip) {
    let timer
    try {
        await Promise.race([
            extractTar(tar, dest, strip).catch(() => undefined),
            new Promise((_, rej) => { timer = setTimeout(() => rej(new Error('extraction hung')), 5000) }),
        ])
    } finally {
        clearTimeout(timer)
    }
}

export async function extract(entries, strip = 0) {
    const marker = { name: markerName(strip), type: 'file', data: 'ok' }
    await run(await buildTar([marker, ...entries]), strip)
}

// `blocks` is an array of Buffers (see rawEntry); the end-of-archive marker is appended.
export async function extractRaw(blocks, strip = 0) {
    const marker = rawEntry({ name: markerName(strip), data: 'ok' })
    const tar = Buffer.concat([marker, ...blocks, Buffer.alloc(1024)])
    await run(await pipeToFile(Readable.from([tar])), strip)
}

function octal(buf, off, len, n) {
    buf.write(n.toString(8).padStart(len - 1, '0') + '\0', off, 'latin1')
}

// Hand-built ustar header: lets tests set prefix, GNU 'L'/'K' types, mode 0, and odd bytes.
export function rawEntry({ name = '', prefix = '', linkname = '', type = '0', mode = 0o644, data = '' }) {
    const body = Buffer.from(data)
    const h = Buffer.alloc(512)
    h.write(name, 0, 100, 'latin1')
    octal(h, 100, 8, mode)
    octal(h, 108, 8, 0)
    octal(h, 116, 8, 0)
    octal(h, 124, 12, body.length)
    octal(h, 136, 12, 0)
    h.fill(' ', 148, 156)
    h.write(type, 156, 1, 'latin1')
    h.write(linkname, 157, 100, 'latin1')
    h.write('ustar\0', 257, 'latin1')
    h.write('00', 263, 'latin1')
    h.write(prefix, 345, 155, 'latin1')
    let sum = 0
    for (const b of h) sum += b
    h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 'latin1')
    const pad = Buffer.alloc((512 - (body.length % 512)) % 512)
    return Buffer.concat([h, body, pad])
}

// One PAX record: "<len> <key>=<value>\n", where <len> counts the whole record.
export function paxRecord(key, value) {
    const rest = ` ${key}=${value}\n`
    let n = Buffer.byteLength(rest) + 1
    while (String(n).length + Buffer.byteLength(rest) !== n) n++
    return n + rest
}

// Everything under `dir`, relative, symlinks not followed.
export function listAll(dir, rel = '') {
    return fs.readdirSync(dir, { withFileTypes: true }).flatMap(d => {
        const p = path.join(rel, d.name)
        return d.isDirectory() ? [p, ...listAll(path.join(dir, d.name), p)] : [p]
    })
}

const isInside = (dir, p) => p === dir || p.startsWith(dir + path.sep)

// Where a symlink really points. The kernel resolves the longest existing
// prefix (so `..` after a symlink goes up from the link target, not
// lexically); the missing tail is joined lexically.
function linkTarget(link) {
    const t = fs.readlinkSync(link)
    const parts = (path.isAbsolute(t) ? t : path.dirname(link) + '/' + t).split('/')
    for (let k = parts.length; k > 0; k--) {
        try {
            return path.join(fs.realpathSync.native(parts.slice(0, k).join('/') || '/'), ...parts.slice(k))
        } catch { /* missing or looping: try a shorter prefix */ }
    }
}

export function expectContained() {
    // 1. canaries untouched, nothing new beside dest or up to two levels above root
    for (const c of canaries) expect(fs.readFileSync(c, 'utf8')).toBe(CANARY)
    expect(fs.readdirSync(sandbox).sort()).toEqual(['canary.txt', 'up'])
    expect(fs.readdirSync(up).sort()).toEqual(['canary.txt', 'root'])
    expect(fs.readdirSync(root).sort()).toEqual(['dest', 'evil.tar', 'outside'])
    expect(fs.readdirSync(outside).sort()).toEqual(['canary.txt'])
    // 2. extraction really ran
    expect(fs.readFileSync(path.join(dest, MARKER), 'utf8')).toBe('ok')
    // 3. no hardlink to a canary, and no symlink left in dest that resolves outside it
    unlockAll(dest)
    const inodes = canaries.map(c => fs.statSync(c).ino)
    const realDest = fs.realpathSync.native(dest)
    const escaping = []
    for (const p of listAll(dest)) {
        const abs = path.join(dest, p)
        const st = fs.lstatSync(abs)
        if (st.isFile()) expect(inodes).not.toContain(st.ino)
        if (st.isSymbolicLink() && !isInside(realDest, linkTarget(abs))) escaping.push(p)
    }
    expect(escaping).toEqual([])
}
