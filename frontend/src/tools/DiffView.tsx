// Side-by-side, line-by-line view; changed lines are highlighted.
// Position-based comparison, not a full diff algorithm.
export default function DiffView({ original, patched }: { original: string; patched: string }) {
  const a = original.split("\n");
  const b = patched.split("\n");
  const n = Math.max(a.length, b.length);
  return (
    <div className="diff">
      <div className="diff-row diff-head"><span /><span>Original</span><span>Patched</span></div>
      {Array.from({ length: n }, (_, i) => {
        const changed = (a[i] ?? "") !== (b[i] ?? "");
        return (
          <div className="diff-row" key={i}>
            <span className="ln">{i + 1}</span>
            <span className={changed ? "old" : ""}>{a[i] || " "}</span>
            <span className={changed ? "new" : ""}>{b[i] || " "}</span>
          </div>
        );
      })}
    </div>
  );
}
