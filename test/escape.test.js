import fs from 'fs'
import path from 'path'
import { root, dest, outside, canary, setup, teardown, extract, expectContained } from './helpers.js'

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
})
