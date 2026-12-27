import { fireEvent, render, screen } from '@testing-library/react'
import { useState } from 'react'
import { describe, expect, it } from 'vitest'
import { makeAgents } from '../test/fixtures'
import { AgentSelector } from './AgentSelector'

function Harness({ over = {} }: { over?: Parameters<typeof makeAgents>[0] }) {
  const [sel, setSel] = useState<string[]>([])
  return <AgentSelector agents={makeAgents(over)} selected={sel} onChange={setSel} platform="web" />
}

describe('AgentSelector', () => {
  it('selecting a dependant auto-selects requirements and shows a note', () => {
    render(<Harness />)
    fireEvent.click(screen.getByTestId('agent-a6_repair'))
    expect(screen.getByTestId('agent-a1_functional')).toBeChecked()
    expect(screen.getByTestId('agent-a5_validation')).toBeChecked()
    expect(screen.getByTestId('agent-note')).toHaveTextContent('selected automatically')
    expect(screen.getByTestId('agent-count')).toHaveTextContent('3 modules selected')
  })

  it('deselecting a required agent deselects dependants', () => {
    render(<Harness />)
    fireEvent.click(screen.getByTestId('agent-a6_repair'))
    fireEvent.click(screen.getByTestId('agent-a1_functional'))
    expect(screen.getByTestId('agent-a5_validation')).not.toBeChecked()
    expect(screen.getByTestId('agent-a6_repair')).not.toBeChecked()
    expect(screen.getByTestId('agent-count')).toHaveTextContent('0 modules selected')
  })

  it('unavailable agents are disabled and show the reason', () => {
    render(<Harness over={{ a3_security: { available: false, reason: 'Scanner offline' } }} />)
    expect(screen.getByTestId('agent-a3_security')).toBeDisabled()
    expect(screen.getByTestId('agent-reason-a3_security')).toHaveTextContent('Scanner offline')
    fireEvent.click(screen.getByTestId('agent-a3_security'))
    expect(screen.getByTestId('agent-a3_security')).not.toBeChecked()
  })

  it('dependants of an unavailable agent are disabled', () => {
    render(<Harness over={{ a1_functional: { available: false, reason: 'No browser' } }} />)
    expect(screen.getByTestId('agent-a5_validation')).toBeDisabled()
    expect(screen.getByTestId('agent-reason-a7_verification')).toHaveTextContent('No browser')
  })
})
