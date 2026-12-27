import { Navigate, Route, Routes } from 'react-router-dom'
import { AuthGuard } from './components/AuthGuard'
import { AppLayout } from './components/Layout'
import { AboutPage } from './pages/About'
import { FaqPage } from './pages/Faq'
import { ForgotPasswordPage } from './pages/ForgotPassword'
import { LandingPage } from './pages/Landing'
import { PrivacyPage } from './pages/Privacy'
import { PublicLayout } from './components/PublicLayout'
import { ResetPasswordPage } from './pages/ResetPassword'
import { TermsPage } from './pages/Terms'
import { LoginPage } from './pages/Login'
import { NotFoundPage } from './pages/NotFound'
import { RegisterPage } from './pages/Register'
import { SafeScanPage } from './pages/SafeScan'

export default function App() {
  return (
    <Routes>
      <Route element={<PublicLayout />}>
        <Route path="/" element={<LandingPage />} />
        <Route path="/about" element={<AboutPage />} />
        <Route path="/faq" element={<FaqPage />} />
        <Route path="/terms" element={<TermsPage />} />
        <Route path="/privacy" element={<PrivacyPage />} />
        <Route path="/login" element={<LoginPage />} />
        <Route path="/register" element={<RegisterPage />} />
        <Route path="/forgot-password" element={<ForgotPasswordPage />} />
        <Route path="/reset-password" element={<ResetPasswordPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
      <Route path="/app" element={<AuthGuard />}>
        <Route element={<AppLayout />}>
          <Route index element={<Navigate to="/app/scan" replace />} />
          <Route path="scan" element={<SafeScanPage />} />
          <Route path="safe-scan" element={<Navigate to="/app/scan" replace />} />
          <Route path="*" element={<NotFoundPage />} />
        </Route>
      </Route>
    </Routes>
  )
}
