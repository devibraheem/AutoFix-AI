export function ErrorState({ message, onRetry, testId = 'error-state' }: { message: string; onRetry?: () => void; testId?: string }) {
  return (
    <div className="error-state" role="alert" data-testid={testId}>
      <h3>Something went wrong</h3>
      <p data-testid="error-message">{message}</p>
      {onRetry && (
        <button type="button" className="btn" onClick={onRetry} data-testid="retry">
          Retry
        </button>
      )}
    </div>
  )
}
