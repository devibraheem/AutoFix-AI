import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import { PublicLayout } from '../components/PublicLayout'
import { AuthContext, type AuthContextValue } from '../lib/auth'
import { AboutPage } from './About'
import { FaqPage } from './Faq'
import { LandingPage } from './Landing'
import { LoginPage } from './Login'
import { PrivacyPage } from './Privacy'
import { RegisterPage } from './Register'
import { TermsPage } from './Terms'

const ctx = (over: Partial<AuthContextValue> = {}): AuthContextValue => ({
  user: null,
  session: null,
  loading: false,
  signIn: async () => undefined,
  signUp: async () => ({ needsConfirmation: true }),
  signOut: async () => undefined,
  requestPasswordReset: async () => undefined,
  updatePassword: async () => undefined,
  ...over,
})

function renderSite(path: string, value = ctx()) {
  return render(
    <AuthContext.Provider value={value}>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route element={<PublicLayout />}>
            <Route path="/" element={<LandingPage />} />
            <Route path="/about" element={<AboutPage />} />
            <Route path="/faq" element={<FaqPage />} />
            <Route path="/terms" element={<TermsPage />} />
            <Route path="/privacy" element={<PrivacyPage />} />
            <Route path="/login" element={<LoginPage />} />
            <Route path="/register" element={<RegisterPage />} />
          </Route>
          <Route path="/app" element={<div data-testid="app-home" />} />
        </Routes>
      </MemoryRouter>
    </AuthContext.Provider>,
  )
}

describe('public website', () => {
  it('landing offers sign up, sign in and links to every public page', () => {
    window.scrollTo = vi.fn()
    renderSite('/')
    expect(screen.getByTestId('cta-register')).toHaveAttribute('href', '/register')
    expect(screen.getByTestId('cta-login')).toHaveAttribute('href', '/login')
    expect(screen.getByTestId('limitations')).toBeInTheDocument()
    const footer = screen.getByTestId('public-footer')
    for (const href of ['/about', '/faq', '/terms', '/privacy']) {
      expect(footer.querySelector(`a[href="${href}"]`)).not.toBeNull()
    }
  })

  it('landing shows a dashboard link when signed in', () => {
    window.scrollTo = vi.fn()
    renderSite('/', ctx({ user: { id: 'u', email: 'a@b.co' } as AuthContextValue['user'] }))
    expect(screen.getByTestId('cta-app')).toHaveAttribute('href', '/app')
    expect(screen.queryByTestId('cta-register')).toBeNull()
  })

  it('FAQ search filters questions and reports no match', () => {
    window.scrollTo = vi.fn()
    renderSite('/faq')
    expect(screen.getByText('How do I sign out?')).toBeInTheDocument()
    fireEvent.change(screen.getByTestId('faq-search'), { target: { value: 'retention' } })
    expect(screen.getByText('How long is my data kept?')).toBeInTheDocument()
    expect(screen.queryByText('How do I sign out?')).toBeNull()
    fireEvent.change(screen.getByTestId('faq-search'), { target: { value: 'zzzzqqq' } })
    expect(screen.getByTestId('faq-empty')).toBeInTheDocument()
  })

  it('terms and privacy render their content', () => {
    window.scrollTo = vi.fn()
    renderSite('/terms')
    expect(screen.getByTestId('terms')).toHaveTextContent('Authorised testing')
    renderSite('/privacy')
    expect(screen.getByTestId('privacy')).toHaveTextContent('Retention and deletion')
  })
})

describe('auth forms', () => {
  it('register validates email, password and terms before calling signUp', async () => {
    window.scrollTo = vi.fn()
    const signUp = vi.fn(async () => ({ needsConfirmation: true }))
    renderSite('/register', ctx({ signUp }))
    fireEvent.click(screen.getByTestId('register-submit'))
    expect(await screen.findByText('Enter a valid email address.')).toBeInTheDocument()
    expect(screen.getByText(/at least 8 characters, including/)).toBeInTheDocument()
    expect(screen.getByText('You must accept the Terms and Privacy Policy.')).toBeInTheDocument()
    expect(signUp).not.toHaveBeenCalled()
  })

  it('register rejects mismatched passwords', async () => {
    window.scrollTo = vi.fn()
    const signUp = vi.fn(async () => ({ needsConfirmation: true }))
    renderSite('/register', ctx({ signUp }))
    fireEvent.change(screen.getByTestId('register-email'), { target: { value: 'a@b.co' } })
    fireEvent.change(screen.getByTestId('register-password'), { target: { value: 'abcdefg1' } })
    fireEvent.change(screen.getByTestId('register-confirm-password'), { target: { value: 'abcdefg2' } })
    fireEvent.click(screen.getByTestId('register-terms'))
    fireEvent.click(screen.getByTestId('register-submit'))
    expect(await screen.findByText('Passwords do not match.')).toBeInTheDocument()
    expect(signUp).not.toHaveBeenCalled()
  })

  it('register submits valid data and shows the confirm-email screen', async () => {
    window.scrollTo = vi.fn()
    const signUp = vi.fn(async () => ({ needsConfirmation: true }))
    renderSite('/register', ctx({ signUp }))
    fireEvent.change(screen.getByTestId('register-email'), { target: { value: 'a@b.co' } })
    fireEvent.change(screen.getByTestId('register-password'), { target: { value: 'abcdefg1' } })
    fireEvent.change(screen.getByTestId('register-confirm-password'), { target: { value: 'abcdefg1' } })
    fireEvent.click(screen.getByTestId('register-terms'))
    fireEvent.click(screen.getByTestId('register-submit'))
    expect(await screen.findByTestId('register-confirm')).toBeInTheDocument()
    expect(signUp).toHaveBeenCalledWith('a@b.co', 'abcdefg1')
  })

  it('login shows a friendly error and does not leak details', async () => {
    window.scrollTo = vi.fn()
    const signIn = vi.fn(async () => {
      throw new Error('Invalid login credentials')
    })
    renderSite('/login', ctx({ signIn }))
    fireEvent.change(screen.getByTestId('login-email'), { target: { value: 'a@b.co' } })
    fireEvent.change(screen.getByTestId('login-password'), { target: { value: 'nope' } })
    fireEvent.click(screen.getByTestId('login-submit'))
    await waitFor(() => expect(screen.getByTestId('login-error')).toHaveTextContent('Incorrect email or password.'))
  })

  it('login validates empty fields and redirects to the dashboard on success', async () => {
    window.scrollTo = vi.fn()
    const signIn = vi.fn(async () => undefined)
    renderSite('/login', ctx({ signIn }))
    fireEvent.click(screen.getByTestId('login-submit'))
    expect(await screen.findByText('Enter your password.')).toBeInTheDocument()
    expect(signIn).not.toHaveBeenCalled()
    fireEvent.change(screen.getByTestId('login-email'), { target: { value: 'a@b.co' } })
    fireEvent.change(screen.getByTestId('login-password'), { target: { value: 'secret123' } })
    fireEvent.click(screen.getByTestId('login-submit'))
    expect(await screen.findByTestId('app-home')).toBeInTheDocument()
  })
})
