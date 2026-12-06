// Sample for sf-js-ssrf (Next.js, NestJS): must be caught on the marked lines.
import { NextRequest, NextResponse } from "next/server";
import { Controller, Get, Query } from "@nestjs/common";

export async function GET(request: NextRequest) {
  const url = request.nextUrl.searchParams.get("url");
  const out = await fetch(url!); // expect: sf-js-ssrf
  return NextResponse.json({ ok: out.ok });
}

@Controller("proxy")
export class ProxyController {
  @Get()
  get(@Query("url") url: string) {
    return fetch(url); // expect: sf-js-ssrf
  }
}
