import assert from 'node:assert/strict';

/** Decode the actual wire payload so base64 cannot hide a sanitization regression. */
export function decodeConnectorContext(raw: string) {
  const body = JSON.parse(raw);
  assert.deepEqual(Object.keys(body).sort(), ['files', 'text']);
  assert.equal(typeof body.text, 'string'); assert.equal(body.files.length, 2);
  for (const file of body.files) {
    assert.deepEqual(Object.keys(file).sort(), ['data', 'mimeType']);
    assert.equal(file.mimeType, 'text/plain');
    assert.equal(Buffer.from(file.data, 'base64').toString('base64'), file.data);
  }
  return { ...JSON.parse(Buffer.from(body.files[0].data, 'base64').toString('utf8')),
    spec: JSON.parse(Buffer.from(body.files[1].data, 'base64').toString('utf8')) };
}
