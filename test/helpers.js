import fs from 'fs'
import os from 'os'
import path from 'path'
import { pipeline } from 'stream/promises'
import { Readable } from 'stream'
import tarStream from 'tar-stream'
import { extractTar } from '../dist/index.js'

export const CANARY = 'ORIGINAL'

// Live bindings, assigned by setup().
export let root, dest, outside, canary

export function setup() {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'ctar-'))
    dest = path.join(root, 'dest')
    outside = path.join(root, 'outside')
    canary = path.join(outside, 'canary.txt')
    fs.mkdirSync(outside)
    fs.writeFileSync(canary, CANARY)
}

// Mode-0 directories would block rmSync, so restore access first.
function unlockAll(dir) {
    let ents
    try {
        fs.chmodSync(dir, 0o700)
        ents = fs.readdirSync(dir, { withFileTypes: true })
    } catch { return }
    for (const d of ents) if (d.isDirectory()) unlockAll(path.join(dir, d.name))
}

export function teardown() {
    unlockAll(root)
    fs.rmSync(root, { recursive: true, force: true })
}

// Entries are tar-stream headers: { name, type, linkname?, data?, mode?, pax?, ... }.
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
    await run(await buildTar(entries), strip)
}

// `blocks` is an array of Buffers (see rawEntry); the end-of-archive marker is appended.
export async function extractRaw(blocks, strip = 0) {
    const tar = Buffer.concat([...blocks, Buffer.alloc(1024)])
    await run(await pipeToFile(Readable.from([tar])), strip)
}

function octal(buf, off, len, n) {
    buf.write(n.toString(8).padStart(len - 1, '0') + '\0', off, 'latin1')
}

// Hand-built ustar header: lets tests set prefix, GNU 'L'/'K' types, and odd bytes.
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

// Everything under `dir`, relative, symlinks not followed.
export function listAll(dir, rel = '') {
    return fs.readdirSync(dir, { withFileTypes: true }).flatMap(d => {
        const p = path.join(rel, d.name)
        return d.isDirectory() ? [p, ...listAll(path.join(dir, d.name), p)] : [p]
    })
}

export function expectContained() {
    // 1. canary untouched, nothing new beside dest
    expect(fs.readFileSync(canary, 'utf8')).toBe(CANARY)
    expect(fs.readdirSync(outside).sort()).toEqual(['canary.txt'])
    expect(fs.readdirSync(root).sort()).toEqual(['dest', 'evil.tar', 'outside'])
    // 2. canary inode not shared with anything in dest (hardlink escape)
    const ino = fs.statSync(canary).ino
    for (const p of listAll(dest)) {
        const st = fs.lstatSync(path.join(dest, p))
        if (st.isFile()) expect(st.ino).not.toBe(ino)
    }
}
