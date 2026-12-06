// Sample for sf-js-shell, first half of a two-file case (Express): the body is read here and
// handed on. The command runs in shell_vulnerable_split_service.ts, where it must be caught.
import type { Request, Response } from "express";

import { pingHost } from "./shell_vulnerable_split_service";

export function pingFromBody(req: Request, res: Response) {
  pingHost(req.body.host);
  res.end();
}
