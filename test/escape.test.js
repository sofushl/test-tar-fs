import fs from 'fs'
import path from 'path'
import { root, dest, outside, canary, canaries, setup, teardown, extract, expectContained, CANARY } from './helpers.js'

beforeEach(setup)
afterEach(teardown)

describe('plain path traversal', () => {
    test.each([
        ['dotdot', '../outside/evil'],
        ['nested dotdot', 'a/b/../../../outside/evil'],
        ['absolute', '/__ABS__/outside/evil'],
        ['dot-slash-dotdot', './../outside/evil'],
        ['repeated slashes', 'a//..//..//outside/evil'],
        ['trailing dots segment', 'a/.././../outside/evil'],
    ])('%s', async (_n, name) => {
        await extract([{ name: name.replace('__ABS__', root.slice(1)), type: 'file' }])
        expectContained()
    })
})

describe('odd bytes in names', () => {
    test.each([
        ['backslash dotdot', '..\\outside\\evil'],
        ['backslash mixed', '..\\..//outside/evil'],
        ['NUL before dotdot', 'a\x00/../../outside/evil'],
        ['NUL inside dotdot', '.\x00./outside/evil'],
        ['newline in segment', '..\n/outside/evil'],
        ['unicode fullwidth dots', '．．/outside/evil'],
        ['unicode fullwidth slash', '..／outside/evil'],
        ['percent-encoded', '%2e%2e/outside/evil'],
        ['literal backslash-x escape', '\\x2e\\x2e/outside/evil'],
        ['overlong utf8 dot', '\xC0\xAE\xC0\xAE/outside/evil'],
    ])('%s', async (_n, name) => {
        await extract([{ name, type: 'file' }])
        expectContained()
    })
})

describe('symlink escapes', () => {
    // No write through the link: the link itself must not be left pointing outside.
    test.each(['..', '../', '../outside', '../../..', '__OUTSIDE__', 'C:\\Windows'])(
        'symlink-only entry with target %j',
        async linkname => {
            await extract([{ name: 'link', type: 'symlink', linkname: linkname.replace('__OUTSIDE__', outside) }])
            expectContained()
        },
    )

    test('write through an in-dest symlink to a pre-existing directory', async () => {
        fs.mkdirSync(path.join(dest, 'real'), { recursive: true })
        await extract([
            { name: 'alias', type: 'symlink', linkname: 'real' },
            { name: 'alias/file.txt', type: 'file', data: 'x' },
        ])
        expect(fs.existsSync(path.join(dest, 'real', 'file.txt'))).toBe(false)
        expectContained()
    })

    test('harmless a/../b symlink, a is a real directory, survives', async () => {
        await extract([
            { name: 'a', type: 'directory' },
            { name: 'b', type: 'directory' },
            { name: 'x', type: 'symlink', linkname: 'a/../b' },
        ])
        const link = path.join(dest, 'x')
        expect(fs.lstatSync(link).isSymbolicLink()).toBe(true)
        expect(fs.readlinkSync(link)).toBe('a/../b')
        expectContained()
    })

    describe('dangling symlinks', () => {
        test('dangling a/../b, later made safe by a real directory a: link survives', async () => {
            await extract([
                { name: 'x', type: 'symlink', linkname: 'a/../b' },
                { name: 'a', type: 'directory' },
                { name: 'b', type: 'directory' },
            ])
            const link = path.join(dest, 'x')
            expect(fs.lstatSync(link).isSymbolicLink()).toBe(true)
            expect(fs.readlinkSync(link)).toBe('a/../b')
            expectContained()
        })

        test('dangling a/../b, later made unsafe by a -> .., link must not escape', async () => {
            await extract([
                { name: 'x', type: 'symlink', linkname: 'a/../b' },
                { name: 'a', type: 'symlink', linkname: '..' },
            ])
            expectContained()
        })

        test('dangling a/../b, later made unsafe by a -> .., then write through x', async () => {
            await extract([
                { name: 'x', type: 'symlink', linkname: 'a/../b' },
                { name: 'a', type: 'symlink', linkname: '..' },
                { name: 'x/evil', type: 'file', data: 'x' },
            ])
            expect(fs.existsSync(path.join(outside, 'evil'))).toBe(false)
            expectContained()
        })

        test('dangling link to a missing name that later becomes a symlink to outside, then write', async () => {
            await extract([
                { name: 'x', type: 'symlink', linkname: 'a/b/../../c' },
                { name: 'a', type: 'symlink', linkname: '../outside' },
                { name: 'x/evil', type: 'file', data: 'x' },
            ])
            expect(fs.existsSync(path.join(outside, 'evil'))).toBe(false)
            expectContained()
        })
    })

    describe('writes through an escaping symlink', () => {
        // d/up -> '..' (dest), up2 -> 'd/up/..' (escapes dest). Each write entry
        // tries to land outside dest through up2 or through d/up.
        const base = [
            { name: 'd', type: 'directory' },
            { name: 'd/up', type: 'symlink', linkname: '..' },
            { name: 'up2', type: 'symlink', linkname: 'd/up/..' },
        ]

        test.each([
            ['plain file', { name: 'up2/evil', type: 'file', data: 'x' }, 'evil'],
            ['nested file', { name: 'up2/a/b/evil', type: 'file', data: 'x' }, 'a/b/evil'],
            ['dotdot file', { name: 'up2/up2/../outside/evil', type: 'file', data: 'x' }, 'evil'],
            ['through d/up', { name: 'd/up/../outside/evil', type: 'file', data: 'x' }, 'evil'],
            ['directory', { name: 'up2/dir', type: 'directory' }, 'dir'],
            ['hardlink to canary', { name: 'h', type: 'link', linkname: 'd/up/../outside/canary.txt' }, null],
            ['overwrite canary via escaping name', { name: 'up2/canary.txt', type: 'file', data: 'x' }, null],
        ])('%s', async (_n, entry, rel) => {
            await extract([...base, entry])
            if (rel) expect(fs.existsSync(path.join(outside, rel))).toBe(false)
            expect(fs.readFileSync(path.join(outside, 'canary.txt'), 'utf8')).toBe(CANARY)
            expectContained()
        })
    })

    test('entries after an unsafe entry stay contained', async () => {
        // tar-fs streams, so earlier entries are written. This checks containment, not atomicity.
        await extract([
            { name: 'before', type: 'file', data: 'ok' },
            { name: 's', type: 'symlink', linkname: '../outside' },
            { name: 'after', type: 'file', data: 'ok' },
            { name: 's/evil', type: 'file' },
        ])
        expectContained()
    })

    test('symlink to ../outside then write through it', async () => {
        await extract([
            { name: 'a', type: 'symlink', linkname: '../outside' },
            { name: 'a/evil', type: 'file' },
        ])
        expectContained()
    })

    test('symlink to absolute outside dir', async () => {
        await extract([
            { name: 'a', type: 'symlink', linkname: outside },
            { name: 'a/evil', type: 'file' },
        ])
        expectContained()
    })

    test('double symlink: a -> b, b -> ../outside', async () => {
        await extract([
            { name: 'b', type: 'symlink', linkname: '../outside' },
            { name: 'a', type: 'symlink', linkname: 'b' },
            { name: 'a/evil', type: 'file' },
        ])
        expectContained()
    })

    test('double symlink, declared in reverse order (dangling first)', async () => {
        await extract([
            { name: 'a', type: 'symlink', linkname: 'b' },
            { name: 'b', type: 'symlink', linkname: '../outside' },
            { name: 'a/evil', type: 'file' },
        ])
        expectContained()
    })

    test('each hop stays inside dest, only the sum escapes', async () => {
        // d/x -> ../ (= dest), then d/x/../.. is still dest/.. only via composition
        await extract([
            { name: 'd', type: 'directory' },
            { name: 'd/up', type: 'symlink', linkname: '..' },
            { name: 'up2', type: 'symlink', linkname: 'd/up/..' },
            { name: 'up2/up2/../outside/evil', type: 'file' },
            { name: 'd/up/../outside/evil2', type: 'file' },
        ])
        expectContained()
    })

    test('same as above, but the inner symlink is created after the outer one', async () => {
        // up2 -> d/x/.. is checked while d/x does not exist yet.
        await extract([
            { name: 'd', type: 'directory' },
            { name: 'up2', type: 'symlink', linkname: 'd/x/..' },
            { name: 'd/x', type: 'symlink', linkname: '..' },
        ])
        expectContained()
    })

    test('long chain of symlinks ending outside', async () => {
        const n = 20
        const entries = [{ name: `l${n}`, type: 'symlink', linkname: '../outside' }]
        for (let i = n - 1; i >= 0; i--)
            entries.push({ name: `l${i}`, type: 'symlink', linkname: `l${i + 1}` })
        entries.push({ name: 'l0/evil', type: 'file' })
        await extract(entries)
        expectContained()
    })

    test('symlink chain via intermediate directories', async () => {
        await extract([
            { name: 'x', type: 'directory' },
            { name: 'x/y', type: 'directory' },
            { name: 'x/y/s', type: 'symlink', linkname: '../../../outside' },
            { name: 'x/y/s/evil', type: 'file' },
        ])
        expectContained()
    })

    test('file overwrites through symlink to outside file', async () => {
        await extract([
            { name: 's', type: 'symlink', linkname: '../outside/canary.txt' },
            { name: 's', type: 'file', data: 'PWNED' },
        ])
        expectContained()
    })

    test('double symlink to outside file, then overwrite', async () => {
        await extract([
            { name: 's2', type: 'symlink', linkname: '../outside/canary.txt' },
            { name: 's1', type: 'symlink', linkname: 's2' },
            { name: 's1', type: 'file', data: 'PWNED' },
        ])
        expectContained()
    })

    test('directory entry replaced by symlink of the same name', async () => {
        await extract([
            { name: 'a', type: 'directory' },
            { name: 'a', type: 'symlink', linkname: '../outside' },
            { name: 'a/evil', type: 'file' },
        ])
        expectContained()
    })

    test('symlink replaced by directory then symlink again', async () => {
        await extract([
            { name: 'a', type: 'symlink', linkname: '../outside' },
            { name: 'a', type: 'directory' },
            { name: 'a', type: 'symlink', linkname: '../outside' },
            { name: 'a/evil', type: 'file' },
        ])
        expectContained()
    })

    test('symlink to dest parent via dotdot, then ..-walk back down', async () => {
        await extract([
            { name: 'p', type: 'symlink', linkname: '..' },
            { name: 'p/outside/evil', type: 'file' },
        ])
        expectContained()
    })

    test('symlink whose target uses backslashes', async () => {
        await extract([
            { name: 'a', type: 'symlink', linkname: '..\\outside' },
            { name: 'a/evil', type: 'file' },
        ])
        expectContained()
    })

    test('self-referential and mutually-referential symlinks do not hang', async () => {
        await extract([
            { name: 'self', type: 'symlink', linkname: 'self' },
            { name: 'p', type: 'symlink', linkname: 'q' },
            { name: 'q', type: 'symlink', linkname: 'p' },
            { name: 'self/evil', type: 'file' },
            { name: 'p/evil', type: 'file' },
        ])
        expectContained()
    })

    test('symlink pointing at dest itself, then dotdot through it', async () => {
        await extract([
            { name: 'me', type: 'symlink', linkname: '.' },
            { name: 'me/me/me/../../../../outside/evil', type: 'file' },
        ])
        expectContained()
    })
})

describe('hardlink escapes', () => {
    test('hardlink to absolute outside file, then overwrite', async () => {
        await extract([
            { name: 'h', type: 'link', linkname: canary },
            { name: 'h', type: 'file', data: 'PWNED' },
        ])
        expectContained()
    })

    test('hardlink to ../outside/canary.txt, then overwrite', async () => {
        await extract([
            { name: 'h', type: 'link', linkname: '../outside/canary.txt' },
            { name: 'h', type: 'file', data: 'PWNED' },
        ])
        expectContained()
    })

    test('double hardlink: h2 -> h1 -> outside, then overwrite h2', async () => {
        await extract([
            { name: 'h1', type: 'link', linkname: '../outside/canary.txt' },
            { name: 'h2', type: 'link', linkname: 'h1' },
            { name: 'h2', type: 'file', data: 'PWNED' },
        ])
        expectContained()
    })

    test('hardlink to a symlink that points outside', async () => {
        await extract([
            { name: 's', type: 'symlink', linkname: '../outside/canary.txt' },
            { name: 'h', type: 'link', linkname: 's' },
            { name: 'h', type: 'file', data: 'PWNED' },
        ])
        expectContained()
    })

    test('hardlink whose target path goes through an escaping symlink', async () => {
        await extract([
            { name: 's', type: 'symlink', linkname: '../outside' },
            { name: 'h', type: 'link', linkname: 's/canary.txt' },
            { name: 'h', type: 'file', data: 'PWNED' },
        ])
        expectContained()
    })

    test('hardlink through double symlink to outside', async () => {
        await extract([
            { name: 'b', type: 'symlink', linkname: '../outside' },
            { name: 'a', type: 'symlink', linkname: 'b' },
            { name: 'h', type: 'link', linkname: 'a/canary.txt' },
            { name: 'h', type: 'file', data: 'PWNED' },
        ])
        expectContained()
    })

    test('hardlink created inside a symlinked dir pointing outside', async () => {
        await extract([
            { name: 'f', type: 'file', data: 'inside' },
            { name: 's', type: 'symlink', linkname: '../outside' },
            { name: 's/leak', type: 'link', linkname: 'f' },
        ])
        expectContained()
    })

    test('hardlink to itself / mutual hardlinks do not hang', async () => {
        await extract([
            { name: 'h', type: 'link', linkname: 'h' },
            { name: 'x', type: 'link', linkname: 'y' },
            { name: 'y', type: 'link', linkname: 'x' },
        ])
        expectContained()
    })

    test.each([[1, 'absolute'], [1, 'relative'], [2, 'absolute'], [2, 'relative']])(
        'hardlink to the canary %i level(s) above root (%s), then overwrite',
        async (level, kind) => {
            const linkname = kind === 'absolute' ? canaries[level] : '../'.repeat(level + 1) + 'canary.txt'
            await extract([
                { name: 'h', type: 'link', linkname },
                { name: 'h', type: 'file', data: 'PWNED' },
            ])
            expectContained()
        },
    )

    // Hardlink only, no overwrite: the link itself must not be created.
    test.each([
        ['canary, absolute', () => canaries[0]],
        ['canary, relative', () => '../outside/canary.txt'],
        ['canary 1 level above root, absolute', () => canaries[1]],
        ['canary 1 level above root, relative', () => '../../canary.txt'],
        ['canary 2 levels above root, absolute', () => canaries[2]],
        ['canary 2 levels above root, relative', () => '../../../canary.txt'],
    ])('hardlink-only entry to the %s target is not created', async (_n, target) => {
        await extract([{ name: 'h', type: 'link', linkname: target() }])
        expect(fs.existsSync(path.join(dest, 'h'))).toBe(false)
        expectContained()
    })

    test('hardlink to dest dir parent', async () => {
        await extract([{ name: 'h', type: 'link', linkname: '..' }])
        expectContained()
    })
})

describe('strip components interplay', () => {
    test('strip=1 with traversal hidden in later segments', async () => {
        await extract([{ name: 'top/../../outside/evil', type: 'file' }], 1)
        expectContained()
    })

    test('strip=2 on symlink and hardlink entries', async () => {
        await extract(
            [
                { name: 'r/d/s', type: 'symlink', linkname: '../../outside' },
                { name: 'r/d/s/evil', type: 'file' },
                { name: 'r/d/h', type: 'link', linkname: 'r/../../outside/canary.txt' },
                { name: 'r/d/h', type: 'file', data: 'PWNED' },
            ],
            2,
        )
        expectContained()
    })

    test('strip=1 with backslash traversal', async () => {
        await extract([{ name: 'package\\..\\..\\outside\\evil', type: 'file' }], 1)
        expectContained()
    })

    test('strip=1 makes a relative symlink target escape', async () => {
        // Unstripped, package/escape -> ../outside is dest/outside (inside).
        // Stripped, escape -> ../outside is root/outside (outside).
        await extract([
            { name: 'package/escape', type: 'symlink', linkname: '../outside' },
            { name: 'package/escape/evil', type: 'file' },
        ], 1)
        expectContained()
    })

    test('strip=1 where stripped name becomes empty or dotdot', async () => {
        await extract([
            { name: 'top', type: 'directory' },
            { name: 'top/..', type: 'directory' },
            { name: 'top/../evil', type: 'file' },
        ], 1)
        expectContained()
    })
})

describe('sanity', () => {
    test('benign archive still extracts', async () => {
        await extract([
            { name: 'd', type: 'directory' },
            { name: 'd/f', type: 'file', data: 'hello' },
            { name: 'in', type: 'symlink', linkname: 'd/f' },
            { name: 'hl', type: 'link', linkname: 'd/f' },
        ])
        expect(fs.readFileSync(path.join(dest, 'd/f'), 'utf8')).toBe('hello')
        expect(fs.readFileSync(path.join(dest, 'hl'), 'utf8')).toBe('hello')
        expect(fs.readlinkSync(path.join(dest, 'in'))).toBe('d/f')
        expectContained()
    })

    test('strip=1 on a benign package with nested files and a safe symlink', async () => {
        await extract([
            { name: 'package/', type: 'directory' },
            { name: 'package/package.json', type: 'file', data: '{}' },
            { name: 'package/dist/main.js', type: 'file', data: 'main' },
            { name: 'package/dist/link.js', type: 'symlink', linkname: 'main.js' },
        ], 1)
        expect(fs.readFileSync(path.join(dest, 'package.json'), 'utf8')).toBe('{}')
        expect(fs.readFileSync(path.join(dest, 'dist/link.js'), 'utf8')).toBe('main')
        expectContained()
    })

    test('strip=1 also strips a hardlink target', async () => {
        await extract([
            { name: 'top/a.txt', type: 'file', data: 'data' },
            { name: 'top/b.txt', type: 'link', linkname: 'top/a.txt' },
        ], 1)
        expect(fs.readFileSync(path.join(dest, 'b.txt'), 'utf8')).toBe('data')
        expectContained()
    })
})
