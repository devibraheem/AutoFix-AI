import { describe, expect, it } from 'vitest'
import { checkPassword, friendlyAuthError, isEmail } from './password'

describe('checkPassword', () => {
  it('rejects short, letter-only and digit-only passwords', () => {
    expect(checkPassword('abc1').valid).toBe(false)
    expect(checkPassword('abcdefgh').valid).toBe(false)
    expect(checkPassword('12345678').valid).toBe(false)
  })
  it('accepts 8+ chars with a letter and a digit', () => {
    expect(checkPassword('abcdefg1').valid).toBe(true)
  })
  it('scores longer mixed passwords higher', () => {
    expect(checkPassword('').score).toBe(0)
    expect(checkPassword('abcdefg1').score).toBeLessThan(checkPassword('Abcdefghij1!x').score)
    expect(checkPassword('Abcdefghij1!x').label).toBe('Strong')
  })
})

describe('isEmail', () => {
  it('validates shape', () => {
    expect(isEmail('a@b.co')).toBe(true)
    expect(isEmail(' a@b.co ')).toBe(true)
    expect(isEmail('a@b')).toBe(false)
    expect(isEmail('not an email')).toBe(false)
  })
})

describe('friendlyAuthError', () => {
  it('maps known errors', () => {
    expect(friendlyAuthError(new Error('Invalid login credentials'), 'signin')).toMatch(/Incorrect email or password/)
    expect(friendlyAuthError(new Error('Failed to fetch'), 'signin')).toMatch(/Cannot reach/)
    expect(friendlyAuthError(new Error('Email not confirmed'), 'signin')).toMatch(/confirm/)
  })
})
