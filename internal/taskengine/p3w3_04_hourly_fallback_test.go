	"os/exec"
	// time.LoadLocation 的 zoneinfoOnce 只在进程内读取一次 ZONEINFO：
	// 同包其它用例若先加载过 Location，本进程再 t.Setenv("ZONEINFO") 不会生效，
	// 故用独立子进程跑真实断言（子进程内首次 LoadLocation 必读到临时 zoneinfo）。
	const childEnv = "TASKENGINE_HOURLY_FALLBACK_CHILD"
	if os.Getenv(childEnv) != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestP3W3HourlySeriesFallbackHasNoDuplicateLabel$", "-test.v")
		cmd.Env = append(os.Environ(), childEnv+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("子进程回拨用例失败: %v\n%s", err, out)
		}
		return
	}
