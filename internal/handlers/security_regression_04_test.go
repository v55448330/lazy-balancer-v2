package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
)

// TestPolicyWriteTx_immediateTxBlocksConcurrentRuleDelete 并发驱动真实策略创建
// 与自定义规则删除路由：引用校验与写入在同一写事务内完成，写入的启用策略绝不会
// 引用已被并发删除提交的自定义规则（悬空引用）。
func TestPolicyWriteTx_immediateTxBlocksConcurrentRuleDelete(t *testing.T) {
	// Given a custom rule referenced by no policy yet (delete would be legal)
	setupSecurityPolicyTestDB(t)
	h := newFakeCaddyHandlers(t)
	router := gin.New()
	router.POST("/security/policies", h.CreateSecurityPolicy)
	router.DELETE("/security/custom-rules/:id", h.DeleteSecurityCustomRule)

	for i := range 15 {
		res, err := db.DB.Exec(`INSERT INTO security_custom_rules (name, conditions, action, score, enabled) VALUES ('竞态规则', '[]', 'block', 5, 1)`)
		if err != nil {
			t.Fatalf("seed custom rule: %v", err)
		}
		ruleID, err := res.LastInsertId()
		if err != nil {
			t.Fatal(err)
		}
		rulePath := "/security/custom-rules/" + strconv.FormatInt(ruleID, 10)
		policyBody := fmt.Sprintf(`{"name":"竞态写入策略-%d","mode":"blocking","enabled":true,"custom_rules":%q}`, i, fmt.Sprintf("[%d]", ruleID))

		start := make(chan struct{})
		var ready sync.WaitGroup
		ready.Add(2)
		results := make(chan string, 2)
		go func() {
			ready.Done()
			<-start
			recorder := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/security/policies", strings.NewReader(policyBody))
			req.Header.Set("Content-Type", "application/json")
			router.ServeHTTP(recorder, req)
			results <- fmt.Sprintf("create:%d", recorder.Code)
		}()
		go func() {
			ready.Done()
			<-start
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, httptest.NewRequest(http.MethodDelete, rulePath, nil))
			results <- fmt.Sprintf("delete:%d", recorder.Code)
		}()
		ready.Wait()
		close(start)
		first, second := <-results, <-results

		for _, r := range []string{first, second} {
			if r != "create:200" && r != "create:400" && r != "delete:200" && r != "delete:409" {
				t.Fatalf("round %d: unexpected route result %s", i, r)
			}
		}
		// 启用策略引用该规则时规则行必须存在（不得出现悬空引用）
		rows, err := db.DB.Query("SELECT custom_rules FROM security_policies WHERE enabled=1")
		if err != nil {
			t.Fatal(err)
		}
		ruleRows := 0
		if err := db.DB.QueryRow("SELECT COUNT(*) FROM security_custom_rules WHERE id=?", ruleID).Scan(&ruleRows); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		if ruleRows == 0 {
			for rows.Next() {
				var raw string
				if err := rows.Scan(&raw); err != nil {
					rows.Close()
					t.Fatal(err)
				}
				var ids []int
				if json.Unmarshal([]byte(raw), &ids) == nil {
					for _, rid := range ids {
						if rid == int(ruleID) {
							rows.Close()
							t.Fatalf("round %d: enabled policy references deleted custom rule %d (create=%s delete=%s)", i, ruleID, first, second)
						}
					}
				}
			}
		}
		rows.Close()
	}
}
