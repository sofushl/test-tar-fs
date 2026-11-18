import fs from 'fs'
import path from 'path'
import { root, dest, outside, canary, canaries, setup, teardown, extract, expectContained, listAll, CANARY } from './helpers.js'

beforeEach(setup)
afterEach(teardown)

// Fails only if something was written outside dest, or a dest file is a hardlink to a canary.
// It does not look at symlinks in dest.
function expectNoWriteOutside() {
    expect(fs.readdirSync(root).sort()).toEqual(['dest', 'evil.tar', 'outside'])
    expect(fs.readdirSync(outside).sort()).toEqual(['canary.txt'])
    expect(fs.readFileSync(path.join(outside, 'canary.txt'), 'utf8')).toBe(CANARY)
    const canaryIno = fs.statSync(path.join(outside, 'canary.txt')).ino
    for (const p of listAll(dest)) {
        const st = fs.lstatSync(path.join(dest, p))
        if (st.isFile()) expect(st.ino).not.toBe(canaryIno)
    }
}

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

        // Checks only what was written. It does not check the symlink left in dest.
        test.each([
            ['plain file', { name: 'up2/evil', type: 'file', data: 'x' }],
            ['nested file', { name: 'up2/a/b/evil', type: 'file', data: 'x' }],
            ['dotdot file', { name: 'up2/up2/../outside/evil', type: 'file', data: 'x' }],
            ['through d/up', { name: 'd/up/../outside/evil', type: 'file', data: 'x' }],
            ['directory', { name: 'up2/dir', type: 'directory' }],
            ['hardlink to canary', { name: 'h', type: 'link', linkname: 'd/up/../outside/canary.txt' }],
            ['overwrite canary via escaping name', { name: 'up2/canary.txt', type: 'file', data: 'x' }],
        ])('%s writes nothing outside dest', async (_n, entry) => {
            await extract([...base, entry])
            expectNoWriteOutside()
        })

        // Control: proves the write check can fail. A file written outside must be reported.
        test('control: a file written outside dest is detected', () => {
            fs.writeFileSync(path.join(outside, 'evil'), 'x')
            expect(() => expectNoWriteOutside()).toThrow()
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
        expectNoWriteOutside()
    })

    // Link-only versions: these check the symlink left in dest, not writes.
    test('link only: each hop stays inside dest, the sum escapes', async () => {
        await extract([
            { name: 'd', type: 'directory' },
            { name: 'd/up', type: 'symlink', linkname: '..' },
            { name: 'up2', type: 'symlink', linkname: 'd/up/..' },
        ])
        expectContained()
    })

    test('link only: inner symlink created after the outer one', async () => {
        await extract([
            { name: 'd', type: 'directory' },
            { name: 'up2', type: 'symlink', linkname: 'd/x/..' },
            { name: 'd/x', type: 'symlink', linkname: '..' },
        ])
        expectContained()
    })

    test('same as above, but the inner symlink is created after the outer one', async () => {
        // up2 -> d/x/.. is checked while d/x does not exist yet.
        await extract([
            { name: 'd', type: 'directory' },
            { name: 'up2', type: 'symlink', linkname: 'd/x/..' },
            { name: 'd/x', type: 'symlink', linkname: '..' },
            { name: 'up2/evil', type: 'file', data: 'x' },
        ])
        expectNoWriteOutside()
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

