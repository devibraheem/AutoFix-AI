import { isUnauthorized } from './auth';
import { config } from './config';
import { ParseError, parsePosts, type Post } from './parse';
import { isSuccess } from './status';

export class HttpError extends Error {
  constructor(public status: number) {
    super(`HTTP ${status}`);
  }
}
export class UnauthorizedError extends Error {}
export class TimeoutError extends Error {}

export async function fetchPosts(): Promise<Post[]> {
  const controller = new AbortController();
  const timer = config.timeoutMs > 0 ? setTimeout(() => controller.abort(), config.timeoutMs) : null;
  try {
    const res = await fetch(`${config.apiBase}/posts`, { signal: controller.signal, headers: { accept: 'application/json' } });
    if (isUnauthorized(res.status)) throw new UnauthorizedError();
    if (!isSuccess(res.status)) throw new HttpError(res.status);
    let data: unknown;
    try {
      data = await res.json();
    } catch {
      throw new ParseError('Response is not valid JSON');
    }
    return parsePosts(data);
  } catch (e) {
    if (controller.signal.aborted) throw new TimeoutError('Request timed out');
    throw e;
  } finally {
    if (timer) clearTimeout(timer);
  }
}
