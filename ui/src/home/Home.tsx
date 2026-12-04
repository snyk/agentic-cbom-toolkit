import { useEffect, useMemo, useState } from 'react'
import { Check, Container, Copy } from 'lucide-react'
import { algorithmsBeneath, formatRelative, type CbomData } from '../cbom/model'
import { useCboms } from '../cbom/store'
import './home.css'

const SCAN_COMMAND = 'claude "Use the skill in skills/scan-image-cbom to scan <image>"'

/** A shell command with a copy button; the icon turns into a check for a moment after copying. */
function CopyableCommand({ command }: { command: string }) {
  const [copied, setCopied] = useState(false)
  useEffect(() => {
    if (!copied) return
    const t = window.setTimeout(() => setCopied(false), 1500)
    return () => window.clearTimeout(t)
  }, [copied])
  const copy = () => navigator.clipboard.writeText(command).then(() => setCopied(true), () => {})
  return (
    <div className="home-command">
      <pre>{command}</pre>
      <button type="button" className="home-copy" aria-label={copied ? 'Copied' : 'Copy command'} title={copied ? 'Copied' : 'Copy'} onClick={copy}>
        {copied ? <Check size={14} /> : <Copy size={14} />}
      </button>
    </div>
  )
}

interface ScanRow {
  data: CbomData
  reachable: number
  conditional: number
}

/** Landing page: recent scans on the left, how to add one on the right. */
export function Home() {
  const cboms = useCboms()
  const rows = useMemo<ScanRow[]>(
    () =>
      cboms
        .map((data) => {
          const algorithms = algorithmsBeneath(data.root)
          return {
            data,
            reachable: algorithms.filter((a) => a.reachability === 'reachable').length,
            conditional: algorithms.filter((a) => a.reachability === 'conditional').length,
          }
        })
        // Newest first; scans without a timestamp go last, by name.
        .sort((a, b) => (b.data.file.generated ?? '').localeCompare(a.data.file.generated ?? '') || a.data.name.localeCompare(b.data.name)),
    [cboms],
  )

  return (
    <div className="home">
      <section className="home-column">
        <h2 className="home-heading">Recent scans</h2>
        {rows.length === 0 ? (
          <p className="home-muted">
            No scans yet. Files in <code>data/images/</code> show up here.
          </p>
        ) : (
          <ul className="home-scans">
            {rows.map(({ data, reachable, conditional }) => (
              <li key={data.name}>
                <a className="home-scan" href={`#/${encodeURIComponent(data.name)}`}>
                  <Container size={16} className="home-scan-icon" />
                  <span className="home-scan-text">
                    <span className="home-scan-line">
                      <span className="home-scan-name">{data.name}</span>
                      <span className="home-chip">{reachable} reachable</span>
                      {conditional > 0 && <span className="home-chip conditional">{conditional} conditional</span>}
                      {data.file.generated && <span className="home-scan-time">{formatRelative(data.file.generated)}</span>}
                    </span>
                    <span className="home-scan-image" title={data.file.image}>
                      {data.file.image}
                    </span>
                  </span>
                </a>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="home-column">
        <h2 className="home-heading">Create a scan</h2>
        <ol className="home-steps">
          <li>
            <strong>Install the tools.</strong> Docker, <a href="https://docs.astral.sh/uv/">uv</a> and the{' '}
            <a href="https://docs.anthropic.com/en/docs/claude-code">Claude Code</a> CLI, and log in to the registry
            if the image is private.
          </li>
          <li>
            <strong>Run the scan</strong> from the repository root:
            <CopyableCommand command={SCAN_COMMAND} />
            The agent follows the generic <code>scan-image-cbom</code> skill (<code>skills/scan-image-cbom/SKILL.md</code>, usable with any coding agent): it pulls the image, probes it offline and writes{' '}
            <code>data/images/&lt;name&gt;.json</code>.
          </li>
          <li>
            <strong>Open it.</strong> The new scan appears in this list and the sidebar without a reload. Run{' '}
            <code>make validate</code> after editing a file by hand.
          </li>
        </ol>
      </section>
    </div>
  )
}
