// what failed, as a note on the commit, so nobody has to sign in and read the whole log to find it
const line = (text) => String(text).replace(/%/g, "%25").replace(/\r?\n/g, "%0A");

export default async function* onGithub(events) {
  for await (const { type, data } of events) {
    // a file or a suite only fails because something in it did
    if (type !== "test:fail" || data.details.error?.failureType === "subtestsFailed") continue;
    const reason = data.details.error?.cause ?? data.details.error;
    yield `::error title=${line(data.name).replace(/:/g, "%3A").replace(/,/g, "%2C")}::${line(reason?.stack ?? reason)}\n`;
  }
}
