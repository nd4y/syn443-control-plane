const MAX_VIDEO_BYTES = 1024 * 1024;
const MAX_SAMPLE_BYTES = 256 * 1024;
const MAX_METADATA_BYTES = 4096;
const PREVIEW_TIMEOUT_MS = 2000;

function invalid() { return Error('Unsupported video preview'); }

function boxes(view, start, end) {
  const result = [];
  for (let offset = start; offset < end;) {
    if (end - offset < 8 || result.length >= 128) throw invalid();
    const size = view.getUint32(offset);
    if (size < 8 || size > end - offset) throw invalid();
    const type = String.fromCharCode(...new Uint8Array(view.buffer, view.byteOffset + offset + 4, 4));
    result.push({type, start: offset + 8, end: offset + size});
    offset += size;
  }
  return result;
}

function box(items, type) {
  const matching = items.filter(item => item.type === type);
  if (matching.length !== 1) throw invalid();
  return matching[0];
}

function firstRow(view, table, rowSize) {
  if (table.end - table.start < 8 + rowSize || view.getUint32(table.start) !== 0) throw invalid();
  const rows = view.getUint32(table.start + 4);
  if (table.start + 8 + rows * rowSize !== table.end) throw invalid();
  return table.start + 8;
}

function readDimensions(sps) {
  if (sps.length < 5 || (sps[0] & 0x9f) !== 7) throw invalid();
  const rbsp = [];
  let zeros = 0;
  for (let i = 1; i < sps.length; i++) {
    const byte = sps[i];
    if (zeros >= 2 && byte === 3) {
      if (i + 1 === sps.length || sps[i + 1] > 3) throw invalid();
      zeros = 0;
      continue;
    }
    rbsp.push(byte);
    zeros = byte === 0 ? zeros + 1 : 0;
  }
  let position = 0;
  const bits = count => {
    if (position + count > rbsp.length * 8) throw invalid();
    let value = 0;
    for (let i = 0; i < count; i++, position++) {
      value = value * 2 + ((rbsp[position >> 3] >> (7 - (position & 7))) & 1);
    }
    return value;
  };
  const integer = limit => {
    let leading = 0;
    while (!bits(1)) if (++leading > 16) throw invalid();
    const value = 2 ** leading - 1 + bits(leading);
    if (value > limit) throw invalid();
    return value;
  };
  const profile = bits(8);
  if (profile !== 66 && profile !== 77 && profile !== 100) throw invalid();
  bits(16); // Constraint flags and level.
  integer(31);
  if (profile === 100) {
    // Keep just the ordinary 8-bit 4:2:0 High profile.
    if (integer(3) !== 1 || integer(6) || integer(6) || bits(1) || bits(1)) throw invalid();
  }
  integer(12);
  const order = integer(2);
  if (order === 0) integer(12);
  else if (order !== 2) throw invalid();
  integer(16);
  bits(1);
  const codedWidth = (integer(79) + 1) * 16;
  const codedHeight = (integer(79) + 1) * 16;
  if (Math.min(codedWidth, codedHeight) > 720 || !bits(1)) throw invalid();
  bits(1);
  let width = codedWidth, height = codedHeight;
  if (bits(1)) {
    width -= 2 * (integer(640) + integer(640));
    height -= 2 * (integer(640) + integer(640));
  }
  if (width <= 0 || height <= 0) throw invalid();
  return {codedWidth, codedHeight, width, height};
}

function configuration(bytes, view, entry) {
  if (entry.type !== 'avc1' || entry.end - entry.start < 86) throw invalid();
  const avc = box(boxes(view, entry.start + 78, entry.end), 'avcC');
  const length = avc.end - avc.start;
  if (length < 12 || length > MAX_METADATA_BYTES) throw invalid();
  const description = Uint8Array.from(bytes.subarray(avc.start, avc.end));
  if (description[0] !== 1 || description[4] !== 0xff || description[5] !== 0xe1) throw invalid();
  const record = new DataView(description.buffer);
  const spsEnd = 8 + record.getUint16(6);
  if (spsEnd + 3 >= length || description[spsEnd] !== 1) throw invalid();
  const pps = spsEnd + 3, ppsEnd = pps + record.getUint16(spsEnd + 1);
  if (pps >= ppsEnd || ppsEnd > length || (description[pps] & 0x9f) !== 8) throw invalid();
  const sps = description.subarray(8, spsEnd);
  const dims = readDimensions(sps);
  if (description[1] !== sps[1] || description[2] !== sps[2] || description[3] !== sps[3] ||
      dims.width !== view.getUint16(entry.start + 24) || dims.height !== view.getUint16(entry.start + 26)) throw invalid();
  if (ppsEnd !== length && (description[1] !== 100 || length - ppsEnd !== 4 ||
      description[ppsEnd] !== 0xfd || description[ppsEnd + 1] !== 0xf8 ||
      description[ppsEnd + 2] !== 0xf8 || description[ppsEnd + 3] !== 0)) throw invalid();
  const codec = 'avc1.' + Array.from(description.subarray(1, 4), value => value.toString(16).padStart(2, '0')).join('');
  return {...dims, config: {codec, description, codedWidth: dims.codedWidth, codedHeight: dims.codedHeight}};
}

function firstPicture(bytes, view, start, size) {
  let picture, count = 0;
  for (let offset = start; offset < start + size;) {
    if (start + size - offset < 5 || ++count > 128) throw invalid();
    const length = view.getUint32(offset), end = offset + 4 + length;
    if (!length || end > start + size || (bytes[offset + 4] & 0x80)) throw invalid();
    const type = bytes[offset + 4] & 31;
    if (type === 5) {
      if (picture) throw invalid();
      picture = Uint8Array.from(bytes.subarray(offset, end));
    } else if (type !== 6 && type !== 9 && type !== 12) {
      // SEI, delimiters and filler are irrelevant to the poster.
      throw invalid();
    }
    offset = end;
  }
  if (!picture) throw invalid();
  return picture;
}

// A single conventional AVC MP4 video track whose first sample is one IDR NAL.
// Audio, external references and timed metadata never go to the decoder.
export function readVideoPoster(bytes) {
  if (bytes.length > MAX_VIDEO_BYTES) throw invalid();
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const roots = boxes(view, 0, bytes.length);
  box(roots, 'ftyp');
  const moov = box(roots, 'moov');
  const media = box(roots, 'mdat');
  const tracks = boxes(view, moov.start, moov.end).filter(item => item.type === 'trak');
  if (!tracks.length || tracks.length > 4) throw invalid();
  const video = [];
  for (const track of tracks) {
    const mdia = box(boxes(view, track.start, track.end), 'mdia');
    const children = boxes(view, mdia.start, mdia.end);
    const handler = box(children, 'hdlr');
    if (handler.end - handler.start < 12) throw invalid();
    if (view.getUint32(handler.start + 8) === 0x76696465) video.push(children); // vide
  }
  if (video.length !== 1) throw invalid();
  const minf = box(video[0], 'minf');
  const stbl = box(boxes(view, minf.start, minf.end), 'stbl');
  const tables = boxes(view, stbl.start, stbl.end);
  const stsd = box(tables, 'stsd');
  if (stsd.end - stsd.start < 8 || view.getUint32(stsd.start) || view.getUint32(stsd.start + 4) !== 1) throw invalid();
  const codec = configuration(bytes, view, box(boxes(view, stsd.start + 8, stsd.end), 'avc1'));
  const stsc = firstRow(view, box(tables, 'stsc'), 12);
  if (view.getUint32(stsc) !== 1 || !view.getUint32(stsc + 4) || view.getUint32(stsc + 8) !== 1) throw invalid();
  const sync = tables.filter(table => table.type === 'stss');
  if (sync.length > 1 || sync.length && view.getUint32(firstRow(view, sync[0], 4)) !== 1) throw invalid();
  const offset = view.getUint32(firstRow(view, box(tables, 'stco'), 4));
  const sizes = box(tables, 'stsz');
  if (sizes.end - sizes.start < 12 || view.getUint32(sizes.start)) throw invalid();
  const uniform = view.getUint32(sizes.start + 4), count = view.getUint32(sizes.start + 8);
  if (!count || sizes.end !== sizes.start + 12 + (uniform ? 0 : count * 4)) throw invalid();
  const size = uniform || view.getUint32(sizes.start + 12);
  if (!size || size > MAX_SAMPLE_BYTES || offset < media.start || offset + size > media.end) throw invalid();
  return {...codec, data: firstPicture(bytes, view, offset, size)};
}

export function decodeVideoPoster(source, signal) {
  return new Promise((resolve, reject) => {
    let settled = false, decoder;
    const finish = frame => {
      if (settled) {
        frame?.close();
        return;
      }
      settled = true;
      clearTimeout(timer);
      signal.removeEventListener('abort', cancel);
      if (decoder && decoder.state !== 'closed') decoder.close();
      if (frame) resolve(frame);
      else reject(invalid());
    };
    const cancel = () => finish();
    const timer = setTimeout(cancel, PREVIEW_TIMEOUT_MS);
    if (signal.aborted) {
      cancel();
      return;
    }
    signal.addEventListener('abort', cancel, {once: true});
    Promise.resolve().then(() => VideoDecoder.isConfigSupported(source.config)).then(support => {
      if (settled) return;
      if (!support.supported) {
        cancel();
        return;
      }
      try {
        decoder = new VideoDecoder({output: finish, error: cancel});
        decoder.configure(support.config);
        decoder.decode(new EncodedVideoChunk({type: 'key', timestamp: 0, data: source.data}));
        decoder.flush().then(cancel, cancel);
      } catch {
        cancel();
      }
    }, cancel);
  });
}
