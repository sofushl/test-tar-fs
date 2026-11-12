import tar from 'tar-fs'
import fs from 'fs'
import { pipeline } from 'stream/promises'

export async function extractTar(
    src: string,
    dest: string,
    strip: number,
): Promise<void> {
    await fs.promises.mkdir(dest, { recursive: true })
    await pipeline(
        fs.createReadStream(src),
        tar.extract(dest, { strip: strip }),
    )
}
