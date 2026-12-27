import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { AgentProgress, AgentState } from '../types/api'
import { AgentCard } from './AgentCard'

const prog = (state: AgentState, over: Partial<AgentProgress> = {}): AgentProgress => ({
  agent_id: 'a1_functional',
  state,
  started_at: null,
  finished_at: null,
  duration_seconds: null,
  findings_count: null,
  detail: null,
  ...over,
})

describe('AgentCard', () => {
  it.each(['queued', 'running', 'completed', 'failed', 'skipped', 'unavailable'] as AgentState[])('renders state %s', (state) => {
    render(<AgentCard agentId="a1_functional" progress={prog(state)} />)
    expect(screen.getByTestId('agent-card-a1_functional')).toHaveAttribute('data-state', state)
    expect(screen.getByTestId('agent-state-a1_functional')).toHaveTextContent(state)
  })

  it('shows no numbers when duration and findings are null', () => {
    render(<AgentCard agentId="a1_functional" progress={prog('running')} />)
    const card = screen.getByTestId('agent-card-a1_functional')
    expect(card.textContent).not.toMatch(/\d/)
    expect(screen.queryByTestId('agent-duration-a1_functional')).toBeNull()
    expect(screen.queryByTestId('agent-findings-a1_functional')).toBeNull()
  })

  it('shows real values including a genuine zero finding count', () => {
    render(<AgentCard agentId="a1_functional" progress={prog('completed', { duration_seconds: 12.3, findings_count: 0, detail: 'done' })} />)
    expect(screen.getByTestId('agent-duration-a1_functional')).toHaveTextContent('12.3 s')
    expect(screen.getByTestId('agent-findings-a1_functional')).toHaveTextContent('Findings: 0')
    expect(screen.getByTestId('agent-detail-a1_functional')).toHaveTextContent('done')
  })

  it('defaults to queued when the backend has not reported progress', () => {
    render(<AgentCard agentId="a2_hci" />)
    expect(screen.getByTestId('agent-card-a2_hci')).toHaveAttribute('data-state', 'queued')
  })
})
