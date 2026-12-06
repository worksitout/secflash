// Sample for sf-js-sql (NestJS, TypeORM): must be caught on the marked lines.
import { Body, Controller, Get, Param, Post, Query } from "@nestjs/common";
import { DataSource } from "typeorm";

@Controller("users")
export class UsersController {
  constructor(private readonly dataSource: DataSource) {}

  @Get()
  find(@Query("name") name: string) {
    return this.dataSource.query(`SELECT * FROM users WHERE name = '${name}'`); // expect: sf-js-sql
  }

  @Get(":id")
  one(@Param("id") id: string) {
    return this.dataSource.query("SELECT * FROM users WHERE id = " + id); // expect: sf-js-sql
  }

  @Post()
  add(@Body() dto: { name: string }) {
    return this.dataSource.query("INSERT INTO users VALUES ('" + dto.name + "')"); // expect: sf-js-sql
  }
}

// A repository of chat rows is still a database: only a chat or model client is left alone.
@Controller("rooms")
export class RoomsController {
  constructor(private readonly chatRepository: { query(sql: string): Promise<unknown> }) {}

  @Get()
  find(@Query("room") room: string) {
    return this.chatRepository.query("SELECT * FROM chats WHERE room = '" + room + "'"); // expect: sf-js-sql
  }
}
