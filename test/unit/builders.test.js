'use strict';

const expect = require('chai').expect;
const HeaderBuilder = require('../../src/core/HeaderBuilder');
const PayloadBuilder = require('../../src/core/PayloadBuilder');

describe('Unit: HeaderBuilder', function () {

  it('defaults alg to HS256', function () {
    const h = new HeaderBuilder().withAlgorithm().build();
    expect(h.alg).to.equal('HS256');
  });

  it('honors a supplied algorithm', function () {
    const h = new HeaderBuilder().withAlgorithm('RS256').build();
    expect(h.alg).to.equal('RS256');
  });

  it('sets typ when withType is called', function () {
    const h = new HeaderBuilder().withAlgorithm('HS256').withType('JWT').build();
    expect(h.typ).to.equal('JWT');
  });

  it('sets kid when withKid is called', function () {
    const h = new HeaderBuilder().withAlgorithm('HS256').withKid('my-key-id').build();
    expect(h.kid).to.equal('my-key-id');
  });

  it('merges custom header fields, with custom taking precedence', function () {
    const h = new HeaderBuilder()
      .withAlgorithm('HS256')
      .withType('JWT')
      .withCustom({ cty: 'JWE', custom: 'x' })
      .build();
    expect(h.cty).to.equal('JWE');
    expect(h.custom).to.equal('x');
    expect(h.typ).to.equal('JWT');
  });

  it('custom can override base fields (alg, typ)', function () {
    const h = new HeaderBuilder()
      .withAlgorithm('HS256')
      .withCustom({ alg: 'HS512' })
      .build();
    expect(h.alg).to.equal('HS512');
  });
});

describe('Unit: PayloadBuilder', function () {

  it('clones object payload by default (mutatePayload=false)', function () {
    const input = { sub: 'u1' };
    const out = new PayloadBuilder(input, { isObjectPayload: true }).build();
    expect(out).to.deep.equal(input);
    expect(out).to.not.equal(input);
  });

  it('mutates input payload when mutatePayload=true', function () {
    const input = { sub: 'u1' };
    const builder = new PayloadBuilder(input, { mutatePayload: true, isObjectPayload: true });
    builder.withTimestamps({});
    const out = builder.build();
    expect(out).to.equal(input);
    expect(input).to.have.property('iat');
  });

  it('passes string payloads through untouched', function () {
    const input = 'a string payload';
    const out = new PayloadBuilder(input, { isObjectPayload: false }).build();
    expect(out).to.equal(input);
  });

  it('withTimestamps sets iat by default', function () {
    const builder = new PayloadBuilder({}, { isObjectPayload: true });
    builder.withTimestamps({});
    expect(builder.build()).to.have.property('iat').that.is.a('number');
  });

  it('withTimestamps deletes iat when noTimestamp:true', function () {
    const builder = new PayloadBuilder({ iat: 12345 }, { isObjectPayload: true });
    builder.withTimestamps({ noTimestamp: true });
    expect(builder.build()).to.not.have.property('iat');
  });

  it('withTimestamps sets exp from expiresIn', function () {
    const builder = new PayloadBuilder({}, { isObjectPayload: true });
    builder.withTimestamps({ expiresIn: '1h' });
    const out = builder.build();
    expect(out).to.have.property('exp').that.is.a('number');
    expect(out.exp - out.iat).to.equal(3600);
  });

  it('withRegisteredClaimsFromOptions maps audience→aud', function () {
    const builder = new PayloadBuilder({}, { isObjectPayload: true });
    builder.withRegisteredClaimsFromOptions({ audience: 'api', issuer: 'me', subject: 's', jwtid: 'j1' });
    const out = builder.build();
    expect(out.aud).to.equal('api');
    expect(out.iss).to.equal('me');
    expect(out.sub).to.equal('s');
    expect(out.jti).to.equal('j1');
  });

  it('withRegisteredClaimsFromOptions throws when claim already exists', function () {
    const builder = new PayloadBuilder({ aud: 'existing' }, { isObjectPayload: true });
    expect(() => builder.withRegisteredClaimsFromOptions({ audience: 'new' }))
      .to.throw(/payload already has an "aud"/);
  });
});
