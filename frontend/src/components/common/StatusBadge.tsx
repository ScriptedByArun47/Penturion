export default function StatusBadge({ label }: { label: string }) {
  const normalized = label.toLowerCase().replace(/\s+/g, "-");
  return <span className={`badge badge-${normalized}`}>{label}</span>;
}
