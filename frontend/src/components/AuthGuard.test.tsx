import { render, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { describe, expect, it } from 'vitest'
import { AuthContext, type AuthContextValue } from '../lib/auth'
import { AuthGuard } from './AuthGuard'

const ctx = (over: Partial<AuthContextValue>): AuthContextValue => ({
  user: null,
  session: null,
  loading: false,
  signIn: async () => undefined,
  signUp: async () => ({ needsConfirmation: false }),
  signOut: async () => undefined,
  requestPasswordReset: async () => undefined,
  updatePassword: async () => undefined,
  ...over,
})

function renderAt(value: AuthContextValue) {
  return render(
    <AuthContext.Provider value={value}>
      <MemoryRouter initialEntries={['/app']}>
        <Routes>
          <Route path="/login" element={<div data-testid="login-page" />} />
          <Route path="/app" element={<AuthGuard />}>
            <Route index element={<div data-testid="secret" />} />
          </Route>
        </Routes>
      </MemoryRouter>
    </AuthContext.Provider>,
  )
}

describe('AuthGuard', () => {
  it('redirects unauthenticated users to /login', () => {
    renderAt(ctx({}))
    expect(screen.getByTestId('login-page')).toBeInTheDocument()
    expect(screen.queryByTestId('secret')).toBeNull()
  })

  it('shows a loading state (no redirect) while the session is resolving', () => {
    renderAt(ctx({ loading: true }))
    expect(screen.getByTestId('auth-loading')).toBeInTheDocument()
    expect(screen.queryByTestId('login-page')).toBeNull()
  })

  it('renders protected content for a signed-in user', () => {
    renderAt(ctx({ user: { id: 'u1', email: 'a@b.c' } as AuthContextValue['user'] }))
    expect(screen.getByTestId('secret')).toBeInTheDocument()
  })
})
