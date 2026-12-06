// Sample for sf-js-sql: must stay quiet.
import { Body, Controller, Get, Param, ParseIntPipe, Post, Query } from "@nestjs/common";
import { DataSource } from "typeorm";

@Controller("users")
export class UsersController {
  constructor(private readonly dataSource: DataSource) {}

  @Get()
  find(@Query("name") name: string) {
    return this.dataSource.query("SELECT * FROM users WHERE name = $1", [name]);
  }

  @Get(":id")
  one(@Param("id", ParseIntPipe) id: number) {
    return this.dataSource.query("SELECT * FROM users WHERE id = " + id);
  }
}

// A chat model's client names its call query() too: the messages go to the model, not to SQL.
@Controller("assistant")
export class AssistantController {
  constructor(private readonly chatService: { query(m: unknown): Promise<string> }) {}

  @Post()
  ask(@Body() messages: { role: string; content: string }[]) {
    return this.chatService.query(messages);
  }
}
