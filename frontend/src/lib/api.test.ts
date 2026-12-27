import { describe, expect, it, vi } from 'vitest'
import { ApiError, createApiClient } from './api'

const resp = (status: number, body?: unknown) =>
  new Response(body === undefined ? null : JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })

function setup(fetchImpl: typeof fetch, token: string | null = 'tok-123') {
  const onUnauthorized = vi.fn()
  const client = createApiClient({ baseUrl: 'http://api.test/', getToken: async () => token, onUnauthorized, fetchImpl })
  return { client, onUnauthorized }
}

describe('api client', () => {
  it('sends the Bearer token and builds the /api/v1 URL with query', async () => {
    const f = vi.fn(async () => resp(200, []))
    const { client } = setup(f as unknown as typeof fetch)
    await client.getEvents('abc', 7)
    const [url, init] = f.mock.calls[0] as unknown as [string, RequestInit]
    expect(url).toBe('http://api.test/api/v1/scans/abc/events?after=7')
    expect((init.headers as Record<string, string>).Authorization).toBe('Bearer tok-123')
  })

  it('omits Authorization without a session token', async () => {
    const f = vi.fn(async () => resp(200, {}))
    const { client } = setup(f as unknown as typeof fetch, null)
    await client.getMe()
    const init = (f.mock.calls[0] as unknown as [string, RequestInit])[1]
    expect((init.headers as Record<string, string>).Authorization).toBeUndefined()
  })

  it('signs the user out on 401 and still throws ApiError', async () => {
    const { client, onUnauthorized } = setup((async () => resp(401, { detail: 'Invalid token' })) as unknown as typeof fetch)
    await expect(client.listProjects()).rejects.toMatchObject({ name: 'ApiError', status: 401, message: 'Invalid token' })
    expect(onUnauthorized).toHaveBeenCalledTimes(1)
  })

  it('does not trigger sign-out for other errors', async () => {
    const { client, onUnauthorized } = setup((async () => resp(403, { detail: 'Not allowed target' })) as unknown as typeof fetch)
    await expect(client.getScan('x')).rejects.toMatchObject({ status: 403, detail: 'Not allowed target' })
    expect(onUnauthorized).not.toHaveBeenCalled()
  })

  it('maps FastAPI 422 detail arrays to a readable message', async () => {
    const { client } = setup((async () => resp(422, { detail: [{ msg: 'field required' }, { msg: 'bad url' }] })) as unknown as typeof fetch)
    await expect(client.createProject({ name: '', platform: 'web' })).rejects.toThrow('field required; bad url')
  })

  it('falls back to a status message when the body is not JSON', async () => {
    const { client } = setup((async () => new Response('boom', { status: 500 })) as unknown as typeof fetch)
    const err = await client.getMe().catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect((err as ApiError).status).toBe(500)
    expect((err as ApiError).message).toContain('500')
  })

  it('maps network failures to ApiError status 0', async () => {
    const { client } = setup((async () => {
      throw new TypeError('Failed to fetch')
    }) as unknown as typeof fetch)
    await expect(client.getMe()).rejects.toMatchObject({ status: 0 })
  })

  it('handles 204 responses', async () => {
    const { client } = setup((async () => new Response(null, { status: 204 })) as unknown as typeof fetch)
    await expect(client.deleteProject('p1')).resolves.toBeUndefined()
  })

  it('posts JSON bodies and multipart uploads without forcing a content type', async () => {
    const f = vi.fn(async () => resp(200, { apk_sha256: 'x' }))
    const { client } = setup(f as unknown as typeof fetch)
    await client.approveRepair('r1', true, true)
    const [, init1] = f.mock.calls[0] as unknown as [string, RequestInit]
    expect(init1.method).toBe('POST')
    expect(JSON.parse(init1.body as string)).toEqual({ approve: true, security_change_approved: true })
    await client.uploadApk(new File(['x'], 'a.apk'), true)
    const [, init2] = f.mock.calls[1] as unknown as [string, RequestInit]
    expect(init2.body).toBeInstanceOf(FormData)
    expect((init2.body as FormData).get('attestation')).toBe('true')
    expect((init2.headers as Record<string, string>)['Content-Type']).toBeUndefined()
  })

  it('downloads report blobs with the Bearer token', async () => {
    const f = vi.fn(async () => new Response('%PDF', { status: 200 }))
    const { client } = setup(f as unknown as typeof fetch)
    const blob = await client.downloadReport('s1', 'pdf')
    expect(blob.size).toBe(4)
    expect((f.mock.calls[0] as unknown as [string])[0]).toBe('http://api.test/api/v1/scans/s1/report.pdf')
  })
})
