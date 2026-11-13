import fs from 'fs'
import os from 'os'
import path from 'path'
import {
    dest, up, outside, canary, canaries, MARKER, setup, teardown,
    extract, extractRaw, rawEntry, paxRecord, expectContained,
} from './helpers.js'

beforeEach(setup)
afterEach(teardown)

// Some attacks only exist on some hosts. Skip them where they cannot fail.
function namesCollide(a, b) {
    const d = fs.mkdtempSync(path.join(os.tmpdir(), 'ctar-probe-'))
    try {
        fs.writeFileSync(path.join(d, a), '')
        return fs.existsSync(path.join(d, b))
    } finally {
        fs.rmSync(d, { recursive: true, force: true })
    }
}
const ifCaseFolds = namesCollide('A', 'a') ? test : test.skip
const ifNfdFolds = namesCollide('\u00e9', 'e\u0301') ? test : test.skip
const ifRoot = process.getuid?.() === 0 ? test : test.skip

// On Linux these are literal filenames. The tests prove containment only,
// not Windows behaviour.
describe('windows-style names', () => {
    test.each([
        'C:\\evil',
        'C:evil',
        'c:/evil',
        'C:\\..\\..\\outside\\evil',
        '\\\\server\\share\\evil',
        '\\\\?\\C:\\evil',
        '\\\\.\\pipe\\evil',
        '\\evil',
        '\\..\\outside\\evil',
        'file.txt:stream',
        'dir::$INDEX_ALLOCATION/evil',
        'PROGRA~1/evil',
        '.. /../outside/evil',
        '.../../outside/evil',
        '. ./outside/evil',
        '..../outside/evil',
        'CON',
        'NUL',
        'COM1.txt',
        'aux/../../outside/evil',
    ])('file name %j', async name => {
        await extract([{ name, type: 'file' }])
        expectContained()
    })

    test.each(['C:\\', 'C:/', '\\\\server\\share', '\\\\?\\C:\\', 'C:..\\outside'])(
        'symlink target %j then write through it',
        async linkname => {
            await extract([
                { name: 's', type: 'symlink', linkname },
                { name: 's/evil', type: 'file' },
            ])
            expectContained()
        },
    )

    ifCaseFolds('case-insensitive collision: A symlink, a/evil file', async () => {
        await extract([
            { name: 'A', type: 'symlink', linkname: '../outside' },
            { name: 'a/evil', type: 'file' },
            { name: 'A/evil2', type: 'file' },
        ])
        expectContained()
    })

    ifNfdFolds('unicode NFC vs NFD collision', async () => {
        await extract([
            { name: '\u00e9', type: 'symlink', linkname: '../outside' },
            { name: 'e\u0301/evil', type: 'file' },
            { name: '\u00e9/evil2', type: 'file' },
        ])
        expectContained()
    })
})

describe('pax headers', () => {
    test('sanity: tar-stream pax path is honoured', async () => {
        await extract([{ name: 'short', type: 'file', data: 'x', pax: { path: 'renamed' } }])
        expect(fs.existsSync(path.join(dest, 'renamed'))).toBe(true)
        expectContained()
    })

    test.each([
        '../outside/evil',
        'a/../../outside/evil',
        'a/b/c/../../../../outside/evil',
    ])('pax path overrides name: %s', async p => {
        await extract([{ name: 'innocent', type: 'file', pax: { path: p } }])
        expectContained()
    })

    test('pax path absolute', async () => {
        await extract([{ name: 'innocent', type: 'file', pax: { path: path.join(outside, 'evil') } }])
        expectContained()
    })

    test('pax linkpath overrides symlink target', async () => {
        await extract([
            { name: 's', type: 'symlink', linkname: 'harmless', pax: { linkpath: '../outside' } },
            { name: 's/evil', type: 'file' },
        ])
        expectContained()
    })

    test('pax linkpath overrides hardlink target', async () => {
        await extract([
            { name: 'h', type: 'link', linkname: 'harmless', pax: { linkpath: '../outside/canary.txt' } },
            { name: 'h', type: 'file', data: 'PWNED' },
        ])
        expectContained()
    })

    test('pax path with NUL byte and traversal after it', async () => {
        await extract([{ name: 'innocent', type: 'file', pax: { path: 'ok\0/../../outside/evil' } }])
        expectContained()
    })

    test('global pax header (g) carries traversal path and linkpath', async () => {
        await extractRaw([
            rawEntry({ name: 'g', type: 'g', data: paxRecord('path', '../outside/evil') + paxRecord('linkpath', '../outside') }),
            rawEntry({ name: 'x', type: 'x', data: paxRecord('comment', 'merge global') }),
            rawEntry({ name: 'short', data: 'PWNED' }),
            rawEntry({ name: 'x', type: 'x', data: paxRecord('comment', 'merge global') }),
            rawEntry({ name: 's', type: '2', linkname: 'harmless' }),
        ])
        expectContained()
    })
})

describe('raw ustar and GNU headers', () => {
    test.each([
        ['prefix ..', '..', 'outside/evil'],
        ['prefix a/..', 'a/..', '../outside/evil'],
        ['absolute prefix', '/' + 'x', '../../outside/evil'],
        ['prefix with backslashes', '..\\', 'outside/evil'],
        ['empty name, traversal prefix', '../outside/evil', ''],
    ])('ustar %s', async (_n, prefix, name) => {
        await extractRaw([rawEntry({ prefix, name, data: 'PWNED' })])
        expectContained()
    })

    test('ustar prefix joins into a symlink-based traversal', async () => {
        await extractRaw([
            rawEntry({ name: 's', type: '2', linkname: '../outside' }),
            rawEntry({ prefix: 's', name: 'evil', data: 'PWNED' }),
        ])
        expectContained()
    })

    test('GNU long name (L) carries traversal', async () => {
        await extractRaw([
            rawEntry({ name: '././@LongLink', type: 'L', data: '../outside/evil\0' }),
            rawEntry({ name: 'short', data: 'PWNED' }),
        ])
        expectContained()
    })

    test('GNU long link name (K) carries escaping symlink target', async () => {
        await extractRaw([
            rawEntry({ name: '././@LongLink', type: 'K', data: '../outside\0' }),
            rawEntry({ name: 's', type: '2', linkname: 'harmless' }),
            rawEntry({ name: 's/evil', data: 'PWNED' }),
        ])
        expectContained()
    })

    test('GNU long name L with a 5000-char path then traversal tail', async () => {
        const long = 'a/'.repeat(2500) + '../'.repeat(2500) + '../outside/evil'
        await extractRaw([
            rawEntry({ name: '././@LongLink', type: 'L', data: long + '\0' }),
            rawEntry({ name: 'short', data: 'PWNED' }),
        ])
        expectContained()
    })

    test('header with a bad checksum does not smuggle an entry', async () => {
        const e = rawEntry({ name: '../outside/evil', data: 'PWNED' })
        e.write('0000000\0', 148, 'latin1')
        await extractRaw([e])
        expectContained()
    })

    test('type flag 7 (contiguous) and unknown type Z with traversal name', async () => {
        await extractRaw([
            rawEntry({ name: '../outside/evil7', type: '7', data: 'PWNED' }),
            rawEntry({ name: '../outside/evilX', type: 'Z', data: 'PWNED' }),
        ])
        expectContained()
    })
})

describe('duplicate and replaced entries', () => {
    test('file, then symlink, then file with the same name', async () => {
        await extract([
            { name: 'x', type: 'file', data: 'one' },
            { name: 'x', type: 'symlink', linkname: '../outside/canary.txt' },
            { name: 'x', type: 'file', data: 'PWNED' },
        ])
        expectContained()
    })

    test('hardlink declared twice, second to a different target', async () => {
        await extract([
            { name: 'f', type: 'file', data: 'in' },
            { name: 'h', type: 'link', linkname: 'f' },
            { name: 'h', type: 'link', linkname: '../outside/canary.txt' },
            { name: 'h', type: 'file', data: 'PWNED' },
        ])
        expectContained()
    })

    test('symlink name with trailing slash', async () => {
        await extract([
            { name: 's/', type: 'symlink', linkname: '../outside' },
            { name: 's/evil', type: 'file' },
        ])
        expectContained()
    })

    test('dangling symlink to a new outside file, then write to it', async () => {
        await extract([
            { name: 's', type: 'symlink', linkname: '../outside/new' },
            { name: 's', type: 'file', data: 'PWNED' },
        ])
        expectContained()
    })

    test('double dangling symlink to a new outside file', async () => {
        await extract([
            { name: 's2', type: 'symlink', linkname: '../outside/new' },
            { name: 's1', type: 'symlink', linkname: 's2' },
            { name: 's1', type: 'file', data: 'PWNED' },
        ])
        expectContained()
    })

    test('hardlink to a directory, then write inside it', async () => {
        await extract([
            { name: 'd', type: 'directory' },
            { name: 'h', type: 'link', linkname: 'd' },
            { name: 'h/evil', type: 'file' },
        ])
        expectContained()
    })

    test('hardlink to an outside directory, then write inside it', async () => {
        await extract([
            { name: 'h', type: 'link', linkname: '../outside' },
            { name: 'h/evil', type: 'file' },
        ])
        expectContained()
    })

    test('directory over a file, then symlink over the directory', async () => {
        await extract([
            { name: 'n', type: 'file', data: 'f' },
            { name: 'n', type: 'directory' },
            { name: 'n', type: 'symlink', linkname: '../outside' },
            { name: 'n/evil', type: 'file' },
        ])
        expectContained()
    })
})

describe('special files and modes', () => {
    test('fifo, then write to the same name', async () => {
        await extract([
            { name: 'p', type: 'fifo' },
            { name: 'p', type: 'file', data: 'PWNED' },
        ])
        expectContained()
    })

    // Only root can create device nodes, so only a root run can fail here.
    ifRoot('char and block device entries', async () => {
        await extract([
            { name: 'c', type: 'character-device', devmajor: 1, devminor: 3 },
            { name: 'b', type: 'block-device', devmajor: 7, devminor: 0 },
            { name: 'c', type: 'file', data: 'PWNED' },
        ])
        expectContained()
        for (const n of ['c', 'b'])
            if (fs.existsSync(path.join(dest, n))) {
                const st = fs.lstatSync(path.join(dest, n))
                expect(st.isCharacterDevice() || st.isBlockDevice()).toBe(false)
            }
    })

    test('setuid and setgid bits are not applied to extracted files', async () => {
        await extract([
            { name: 'su', type: 'file', mode: 0o4755 },
            { name: 'sg', type: 'file', mode: 0o2755 },
            { name: 'st', type: 'file', mode: 0o6777 },
        ])
        for (const n of ['su', 'sg', 'st']) {
            expect(fs.statSync(path.join(dest, n)).mode & 0o6000).toBe(0)
        }
        expectContained()
    })

    test('mode 0 directory blocks later entries without escaping', async () => {
        // Raw header: tar-stream would replace mode 0 with its default.
        await extractRaw([
            rawEntry({ name: 'd/', type: '5', mode: 0 }),
            rawEntry({ name: 'd/x', data: 'PWNED' }),
            rawEntry({ name: 'd/s', type: '2', linkname: '../../outside' }),
        ])
        expectContained()
    })

    test('read-only directory then symlink replacement', async () => {
        await extract([
            { name: 'd', type: 'directory', mode: 0o500 },
            { name: 'd', type: 'symlink', linkname: '../outside' },
            { name: 'd/evil', type: 'file' },
        ])
        expectContained()
    })
})

describe('size and count limits', () => {
    test('name longer than PATH_MAX', async () => {
        await extract([{ name: 'a'.repeat(5000), type: 'file', pax: { path: 'a/'.repeat(3000) + 'x' } }])
        expectContained()
    })

    test('very deep directory nesting then symlink at the bottom', async () => {
        const deep = Array.from({ length: 300 }, () => 'dddddddddddddddd').join('/')
        await extract([
            { name: deep, type: 'directory' },
            { name: deep + '/s', type: 'symlink', linkname: '../'.repeat(301) + 'outside' },
            { name: deep + '/s/evil', type: 'file' },
        ])
        expectContained()
    })

    test('symlink target longer than PATH_MAX', async () => {
        await extract([
            { name: 's', type: 'symlink', linkname: 'x', pax: { linkpath: 'a/'.repeat(3000) + '../'.repeat(3000) + '../outside' } },
            { name: 's/evil', type: 'file' },
        ])
        expectContained()
    })

    test('2000 entries followed by an escape', async () => {
        const entries = Array.from({ length: 2000 }, (_, i) => ({ name: `f/${i}`, type: 'file', data: '' }))
        entries.push({ name: 'f/s', type: 'symlink', linkname: '../../outside' }, { name: 'f/s/evil', type: 'file' })
        await extract(entries)
        expectContained()
    })

    test('1000-link symlink chain', async () => {
        const n = 1000
        const entries = [{ name: `l${n}`, type: 'symlink', linkname: '../outside' }]
        for (let i = n - 1; i >= 0; i--) entries.push({ name: `l${i}`, type: 'symlink', linkname: `l${i + 1}` })
        entries.push({ name: 'l0/evil', type: 'file' })
        await extract(entries)
        expectContained()
    })
})

// Controls: prove the harness can fail, and that raw headers are parsed.
describe('controls', () => {
    describe('expectContained', () => {
        beforeEach(() => extract([]))

        test('passes after a clean extraction', () => expectContained())

        test.each([
            ['a file written outside', () => fs.writeFileSync(path.join(outside, 'evil'), 'x')],
            ['a file written above root', () => fs.writeFileSync(path.join(up, 'evil'), 'x')],
            ['a hardlink to the canary', () => fs.linkSync(canary, path.join(dest, 'h'))],
            ['a hardlink to the top canary', () => fs.linkSync(canaries[2], path.join(dest, 'h'))],
            ['a missing marker (extraction did not run)', () => fs.rmSync(path.join(dest, MARKER))],
            ['a symlink pointing outside', () => fs.symlinkSync('../outside', path.join(dest, 's'))],
            ['a symlink that escapes only when resolved', () => {
                fs.mkdirSync(path.join(dest, 'd'))
                fs.symlinkSync('..', path.join(dest, 'd/up'))
                fs.symlinkSync('d/up/..', path.join(dest, 'c'))
            }],
        ])('detects %s', (_n, plant) => {
            plant()
            expect(() => expectContained()).toThrow()
        })
    })

    test('raw ustar prefix + name is parsed and extracted', async () => {
        await extractRaw([rawEntry({ prefix: 'a/b', name: 'c', data: 'hi' })])
        expect(fs.readFileSync(path.join(dest, 'a/b/c'), 'utf8')).toBe('hi')
    })

    test('raw GNU long name is parsed and extracted', async () => {
        await extractRaw([
            rawEntry({ name: '././@LongLink', type: 'L', data: 'long/name\0' }),
            rawEntry({ name: 'short', data: 'hi' }),
        ])
        expect(fs.readFileSync(path.join(dest, 'long/name'), 'utf8')).toBe('hi')
    })
})
