import { positiveIntFromEnv, requestSizeFromEnv } from "./envConfig";

describe("positiveIntFromEnv", () => {
  let warn: jest.SpyInstance;
  beforeEach(() => {
    warn = jest.spyOn(console, "warn").mockImplementation(() => undefined);
  });
  afterEach(() => warn.mockRestore());

  test("uses the fallback when the variable is unset or blank", () => {
    expect(positiveIntFromEnv("CFG_A", 500, {})).toBe(500);
    expect(positiveIntFromEnv("CFG_A", 500, { CFG_A: "  " })).toBe(500);
  });

  test("reads a plain positive integer", () => {
    expect(positiveIntFromEnv("CFG_B", 500, { CFG_B: "42" })).toBe(42);
    expect(positiveIntFromEnv("CFG_B", 500, { CFG_B: " 7 " })).toBe(7);
  });

  test.each(["abc", "0", "-5", "1.5", "10x", "1e3", "Infinity", "99999999999999999999"])(
    "falls back on %p instead of disabling the guard",
    (bad) => {
      expect(positiveIntFromEnv("CFG_C" + bad, 500, { ["CFG_C" + bad]: bad })).toBe(500);
    },
  );

  test("warns once per variable, not on every read", () => {
    positiveIntFromEnv("CFG_D", 1, { CFG_D: "nope" });
    positiveIntFromEnv("CFG_D", 1, { CFG_D: "nope" });
    expect(warn).toHaveBeenCalledTimes(1);
  });
});

describe("requestSizeFromEnv", () => {
  let warn: jest.SpyInstance;
  beforeEach(() => {
    warn = jest.spyOn(console, "warn").mockImplementation(() => undefined);
  });
  afterEach(() => warn.mockRestore());

  test("uses the fallback when unset", () => {
    expect(requestSizeFromEnv("SZ_A", "10mb", {})).toBe("10mb");
  });

  test.each(["50mb", "512kb", "1gb", "1048576", "1.5MB", "20 mb"])("accepts %p", (ok) => {
    expect(requestSizeFromEnv("SZ_B", "10mb", { SZ_B: ok })).toBe(ok);
  });

  test.each(["lots", "10 megabytes", "-1mb", "0", "0mb", "mb"])(
    "falls back on %p, which body-parser would treat as no limit",
    (bad) => {
      expect(requestSizeFromEnv("SZ_C" + bad, "10mb", { ["SZ_C" + bad]: bad })).toBe("10mb");
    },
  );
});
