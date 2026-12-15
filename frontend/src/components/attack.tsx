// shared by the pages about real attacks and att&ck techniques

export function AttackNotice({ about }: { about: { notice: string; version?: string } }) {
  return (
    <p className="label notice">
      from <a href="https://attack.mitre.org" target="_blank" rel="noreferrer">mitre att&ck</a>
      {about.version && ` ${about.version}`}. {about.notice}
    </p>
  );
}
