// Sample for sf-js-xss (Next.js page and route handler): must be caught on the marked lines.
export default async function Page({ searchParams }: { searchParams: Promise<{ q: string }> }) {
  const { q } = await searchParams;
  return <div dangerouslySetInnerHTML={{ __html: q }} />; // expect: sf-js-xss
}

export async function GET(request: Request) {
  const name = new URL(request.url).searchParams.get("name");
  return new Response(`<h1>${name}</h1>`, { headers: { "Content-Type": "text/html" } }); // expect: sf-js-xss
}
