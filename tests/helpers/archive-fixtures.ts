import tarStream from 'tar-stream';
import yazl from 'yazl';
import zlib from 'zlib';

export interface ArchiveEntrySpec {
  name: string;
  content?: string | Buffer;
  type?: 'file' | 'directory' | 'symlink' | 'link' | 'fifo';
  linkname?: string;
  mode?: number;
}

export async function buildZipBuffer(entries: ArchiveEntrySpec[]): Promise<Buffer> {
  const placeholders: Array<{ placeholder: string; rawName: string }> = [];

  const buffer = await new Promise<Buffer>((resolve, reject) => {
    const zipfile = new yazl.ZipFile();
    const chunks: Buffer[] = [];

    zipfile.outputStream.on('data', (c: Buffer) => chunks.push(c));
    zipfile.outputStream.on('error', reject);
    zipfile.outputStream.on('end', () => resolve(Buffer.concat(chunks)));

    entries.forEach((entry, idx) => {
      let safeName = entry.name;
      if (entry.name.includes('..') || entry.name.startsWith('/') || entry.name.includes('\\')) {
        const prefix = `p${idx}_`;
        const padLen = Math.max(1, Buffer.byteLength(entry.name, 'utf8') - prefix.length);
        safeName = prefix + 'x'.repeat(padLen);
        placeholders.push({ placeholder: safeName, rawName: entry.name });
      }

      if (entry.type === 'directory') {
        zipfile.addEmptyDirectory(safeName);
      } else {
        const buf =
          typeof entry.content === 'string'
            ? Buffer.from(entry.content, 'utf8')
            : (entry.content ?? Buffer.alloc(0));
        zipfile.addBuffer(buf, safeName, {
          mode: entry.mode ?? (entry.type === 'symlink' ? 0o120777 : 0o100644),
        });
      }
    });
    zipfile.end();
  });

  if (placeholders.length === 0) {
    return buffer;
  }

  const patched = Buffer.from(buffer);
  for (const { placeholder, rawName } of placeholders) {
    const findBuf = Buffer.from(placeholder, 'utf8');
    const replaceBuf = Buffer.from(rawName, 'utf8');
    if (findBuf.length !== replaceBuf.length) {
      throw new Error('ZIP raw entry patch length mismatch');
    }
    let offset = 0;
    while ((offset = patched.indexOf(findBuf, offset)) !== -1) {
      replaceBuf.copy(patched, offset);
      offset += replaceBuf.length;
    }
  }
  return patched;
}

export async function buildTarGzBuffer(entries: ArchiveEntrySpec[]): Promise<Buffer> {
  return new Promise<Buffer>((resolve, reject) => {
    const pack = tarStream.pack();
    const gzip = zlib.createGzip();
    const chunks: Buffer[] = [];

    gzip.on('data', (c: Buffer) => chunks.push(c));
    gzip.on('error', reject);
    gzip.on('end', () => resolve(Buffer.concat(chunks)));
    pack.on('error', reject);

    pack.pipe(gzip);

    for (const entry of entries) {
      const type = entry.type ?? 'file';
      if (type === 'directory') {
        pack.entry({ name: entry.name, type: 'directory', mode: entry.mode ?? 0o755 });
      } else if (type === 'symlink' || type === 'link' || type === 'fifo') {
        pack.entry({
          name: entry.name,
          type,
          linkname: entry.linkname ?? '/etc/passwd',
          mode: entry.mode ?? 0o644,
        });
      } else {
        const buf =
          typeof entry.content === 'string'
            ? Buffer.from(entry.content, 'utf8')
            : (entry.content ?? Buffer.alloc(0));
        pack.entry({ name: entry.name, type: 'file', mode: entry.mode ?? 0o644 }, buf);
      }
    }

    pack.finalize();
  });
}
