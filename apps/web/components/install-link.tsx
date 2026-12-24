import Link from "next/link";

/** The way from anything this site shows to what protects a machine. */
export function InstallLink() {
  return (
    <Link href="/#install" className="text-sm underline underline-offset-4">
      Install the local proxy
    </Link>
  );
}
