import Link from "next/link";

/** A page named in the navigation that a later phase builds. Says so plainly. */
export function Upcoming({
  title,
  phase,
  will,
  today,
}: {
  title: string;
  phase: number;
  will: string;
  today: { href: string; label: string };
}) {
  return (
    <div className="mx-auto min-h-[60vh] max-w-2xl px-4 py-20 sm:px-6">
      <h1 className="font-serif text-5xl">{title}</h1>
      <p className="mt-4 text-muted">
        This page is not built yet. It arrives in Phase {phase} and will {will}.
      </p>
      <Link href={today.href} className="mt-6 inline-block underline">
        {today.label}
      </Link>
    </div>
  );
}
