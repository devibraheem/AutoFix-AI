import { diffLineKind } from '../lib/diff'

export function DiffView({ diff, testId = 'diff-view' }: { diff: string; testId?: string }) {
  const lines = diff.replace(/\r\n/g, '\n').split('\n')
  return (
    <div className="diff" role="region" aria-label="Proposed code diff" tabIndex={0} data-testid={testId}>
      {lines.map((l, i) => {
        const kind = diffLineKind(l)
        return (
          <code key={i} className={`diff-line ${kind}`} data-kind={kind}>
            {l || ' '}
          </code>
        )
      })}
    </div>
  )
}
