// Sample for sf-js-sql (Next.js route handler, Prisma, knex): must be caught on the marked lines.
import { NextRequest, NextResponse } from "next/server";
import { prisma, knex } from "./db";

export async function GET(request: NextRequest) {
  const name = request.nextUrl.searchParams.get("name");
  const rows = await prisma.$queryRawUnsafe(`SELECT * FROM users WHERE name = '${name}'`); // expect: sf-js-sql
  return NextResponse.json(rows);
}

export async function POST(request: Request) {
  const body = await request.json();
  const rows = await knex("users").whereRaw("name = '" + body.name + "'"); // expect: sf-js-sql
  return NextResponse.json(rows);
}
