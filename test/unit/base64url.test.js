'use strict';

const expect = require('chai').expect;
const base64url = require('../../src/util/base64url');

describe('Unit: base64url helpers', function () {

  it('encode/decode round-trip for plain ASCII', function () {
    const input = 'Hello, World!';
    expect(base64url.decode(base64url.encode(input))).to.equal(input);
  });

  it('encode/decode round-trip for UTF-8 / unicode', function () {
    const input = 'café 🔐 ☃';
    expect(base64url.decode(base64url.encode(input))).to.equal(input);
  });

  it('strips trailing padding =', function () {
    const out = base64url.encode('a');
    expect(out.endsWith('=')).to.be.false;
  });

  it('replaces + with - and / with _', function () {
    // "subjects" base64-encodes to "c3ViamVjdHM=" (no + or /)
    // Find a string that produces + and / — "?>>" base64s to "Pz4+"
    const out = base64url.encode('?>>');
    expect(out).to.not.include('+');
    expect(out).to.not.include('/');
  });

  it('decode reverses URL-safe characters', function () {
    const original = '?>>';
    const encoded = base64url.encode(original);
    expect(base64url.decode(encoded)).to.equal(original);
  });

  it('decodeToBuffer returns a Buffer', function () {
    const buf = base64url.decodeToBuffer(base64url.encode('xyz'));
    expect(Buffer.isBuffer(buf)).to.be.true;
    expect(buf.toString('utf8')).to.equal('xyz');
  });

  it('decode throws on non-string input', function () {
    expect(() => base64url.decode(42)).to.throw(/input must be a string/);
  });
});
