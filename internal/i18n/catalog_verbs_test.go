package i18n

import (
	"fmt"
	"sort"
	"strings"
	"testing"
)

// 模板动词白名单：目录母本的占位符只能是 %s/%d/%v/%q（与前端 formatApiMessage /
// RenderTemplate 同集合，%% 为字面百分号）。契约外动词（%t、%.4f…）后端 fmt 能渲染
// 母本，但前端按键重装时原样直出、参数丢失——audit.* 两条词条曾把「启用：%t」
// 「纬度 %.4f」直出到操作日志明细列而现有守卫查不到。需要布尔/小数时在写点预格式化
// 成字符串再走 %s。
func TestCatalog_templatesUseOnlyContractVerbs(t *testing.T) {
	var bad []string
	for key, zh := range catalog {
		for i := 0; i < len(zh); i++ {
			if zh[i] != '%' {
				continue
			}
			if i+1 >= len(zh) {
				bad = append(bad, key+": 悬空 %")
				break
			}
			verb := zh[i+1]
			if verb == '%' {
				i++
				continue
			}
			if verb != 's' && verb != 'd' && verb != 'v' && verb != 'q' {
				bad = append(bad, fmt.Sprintf("%s: %%%c", key, verb))
				break
			}
			i++
		}
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		t.Fatalf("契约外模板动词 %d 条（前端渲染器只认 %%s/%%d/%%v/%%q）: %s", len(bad), strings.Join(bad, "; "))
	}
}
