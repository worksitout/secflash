// Sample for sf-js-sql: must stay quiet. Prisma's tagged template and filters are parameters.
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "./db";

export async function GET(request: NextRequest) {
  const name = request.nextUrl.searchParams.get("name");
  const rows = await prisma.$queryRaw`SELECT * FROM users WHERE name = ${name}`;
  return NextResponse.json(rows);
}

export async function POST(request: Request) {
  const body = await request.json();
  return NextResponse.json(await prisma.user.findMany({ where: { name: body.name } }));
}
