// Sample for sf-js-xss: must stay quiet.
import DOMPurify from "isomorphic-dompurify";

export default async function Page({ searchParams }: { searchParams: Promise<{ q: string }> }) {
  const { q } = await searchParams;
  return (
    <div>
      {q}
      <p dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(q) }} />
    </div>
  );
}

export async function GET(request: Request) {
  const name = new URL(request.url).searchParams.get("name");
  return new Response(`Hello ${name}`, { headers: { "Content-Type": "text/plain" } });
}
