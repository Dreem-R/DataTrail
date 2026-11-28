// Synthetic fixture for the code scanner tests. No real personal data.
import { Router, Request, Response } from "express";
import { prisma } from "../db";
import { logger } from "../logger";

const router = Router();

router.post("/users", async (req: Request, res: Response) => {
  const { name, email, phone: mobile, address = "" } = req.body;
  const user = await prisma.user.create({ data: { name, email, mobile, address } });
  logger.info(`created user ${req.body.email}`);
  res.json(user);
});

router.get("/users/search", (req, res) => {
  const pan = req.query.pan;
  const city = req.query?.["city"];
  res.json({ pan, city });
});

router.route("/users/:id").put(async (req, res) => {
  const body = req.body;
  await prisma.user.update({ where: { id: req.params.id }, data: { dob: body.dob } });
  res.sendStatus(204);
});

router.patch("/users/:id/kyc", ({ body: { aadhaar, pan_no } }, res) => {
  res.json({ ok: Boolean(aadhaar && pan_no) });
});

export default router;
