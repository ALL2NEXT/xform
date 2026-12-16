import { mihomoRules } from "./cores/mihomo.js";
import { singBoxRules } from "./cores/sing-box.js";
import { xrayRules } from "./cores/xray.js";

export const rules = [...singBoxRules, ...xrayRules, ...mihomoRules];
