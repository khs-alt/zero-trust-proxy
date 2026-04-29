package policy

import (
	"strings"
	"testing"
)

// ============================================================
// Go 테스트의 기본 형태
//
// - 파일 이름은 _test.go 로 끝나야 한다 (이 파일처럼).
// - 함수 이름은 Test 로 시작해야 한다 (예: TestFoo).
// - *testing.T 를 받는다.
// - t.Errorf : 실패 메시지를 남기지만 계속 진행.
// - t.Fatalf : 실패 즉시 중단 (이후 코드 실행 안 함).
//
// 실행:
//   go test ./internal/policy/...
//   go test -v ./internal/policy/...        // verbose, 각 테스트 결과 출력
//   go test -run TestSanity ./internal/policy/...   // 이름으로 필터
// ============================================================

func TestSanity(t *testing.T) {
	// 가장 단순한 테스트 — Rule 하나가 validateRule 을 통과하는지.
	r := Rule{Name: "ok", Action: "allow"}
	if err := validateRule(&r); err != nil {
		t.Errorf("expected no error, got %v", err)
	}
}

// ============================================================
// Table-driven test — Go 의 사실상 표준 패턴
//
// 케이스를 슬라이스에 모아두고 for + t.Run 으로 각각 서브테스트로
// 분리 실행한다. 케이스 추가가 한 줄, 실패 메시지에 어떤 케이스가
// 떨어졌는지 자동 표시.
// ============================================================

func TestValidateRule_Table(t *testing.T) {
	tests := []struct {
		name        string
		rule        Rule
		wantErr     bool
		errContains string
	}{
		{"placeholder_valid", Rule{Name: "ok", Action: "allow"}, false, ""},
		{"miss_name", Rule{Name: "", Action: "allow"}, true, "name is required"},
		{"unknown_action", Rule{Name: "ok", Action: ""}, true, "unknown action"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateRule(&tt.rule)
			if (err != nil) != tt.wantErr {
				t.Errorf("err=%v, wantErr=%v", err, tt.wantErr)
			}
			if tt.errContains != "" && err != nil && !strings.Contains(err.Error(), tt.errContains) {
				t.Errorf("err=%q, want contains %q", err, tt.errContains)
			}
		})
	}
}

func TestPDPPortMatch(t *testing.T) {
	rules := []Rule{
		{
			Name: "deny-first", Action: "deny", Priority: 10,
			Conditions: RuleConditions{DestPorts: []int{80}}},
		{Name: "allow-second", Action: "allow", Priority: 20,
			Conditions: RuleConditions{DestPorts: []int{80}}},
	}
	pdp := NewPDP(rules, Allow)
	got := pdp.Evaluate(PolicyInput{DestPort: 80})
	if got != Deny {
		t.Errorf("first-match (priority 10 deny) should win, got %v", got)
	}
}

func TestPDPFirstMatchWins(t *testing.T) {
	rule := []Rule{
		{
			Name:     "block-internal",
			Action:   "deny",
			Priority: 10,
			Conditions: RuleConditions{
				SourceCIDRs: []string{"10.0.0.0/24"},
			},
		},
		{
			Name:     "allow-internal",
			Action:   "allow",
			Priority: 9,
			Conditions: RuleConditions{
				SourceCIDRs: []string{"10.0.0.0/32"},
			},
		},
	}
	pdp := NewPDP(rule, Allow)

	cases := []struct {
		ip   string
		want Decision
	}{
		{"10.0.0.5", Deny},
		{"10.0.0.255", Deny},
		{"10.0.1.1", Allow},
		{"192.168.1.1", Allow},
		{"10.0.0.0", Allow},
	}
	for _, c := range cases {
		t.Run(c.ip, func(t *testing.T) {
			input := PolicyInput{SourceIP: c.ip}
			got := pdp.Evaluate(input)
			if got != c.want {
				t.Errorf("ip=%s: got %v, want %v", c.ip, got, c.want)
			}
		})
	}
}

func TestPDPMethodMatch(t *testing.T) {
	rule := []Rule{
		{
			Name:     "block-internal",
			Action:   "deny",
			Priority: 10,
			Conditions: RuleConditions{
				Methods: []string{"GET"},
			},
		},
	}

	pdp := NewPDP(rule, Allow)

	cases := []struct {
		method string
		want   Decision
	}{
		{"GET", Deny},
		{"OPTIONS", Allow},
	}
	for _, c := range cases {
		t.Run(c.method, func(t *testing.T) {
			input := PolicyInput{Method: c.method}
			got := pdp.Evaluate(input)
			if got != c.want {
				t.Errorf("method=%s: got %v, want %v", c.method, got, c.want)
			}
		})
	}
}

// ============================================================
// 너가 직접 추가할 테스트 아이디어 (난이도 순)
//
// [쉬움]
//   1. TestValidateRule_Table 에 invalid 케이스 추가 (이름 빠짐, 모르는 액션, 망가진 CIDR ...)
//   2. TestPDPDefaultAction: 매치 안 되면 default 로 떨어지는지
//
// [중간]
//   3. TestPDPCIDRMatch: SourceCIDRs 룰이 /24 안의 IP 만 매치하는지
//      - NewPDP 로 PDP 생성
//      - PolicyInput{SourceIP: "10.0.0.5"} 로 Evaluate 호출
//      - 결과가 Deny / Allow 인지 비교
//
//   4. TestPDPFirstMatchWins: priority 작은 룰이 먼저 매치되는지
//      - 같은 조건에 action 이 다른 두 룰을 만들어
//      - priority 가 작은 것의 action 이 반환되는지
//
// [응용]
//   5. TestValidateRuleNormalizesMethods: get/POST/Put 입력 후
//      r.Conditions.Methods 가 ["GET","POST","PUT"] 로 정규화 됐는지
//      (validateRule 이 슬라이스 원소를 직접 수정하니, 원본 슬라이스를
//       검사하는 형태)
//
//   6. TestPDPGlobMatch: SNI "*.naver.com" 룰이 "www.naver.com" 은
//      매치하지만 "naver.com" (apex) 은 매치 안 하는지
//      → glob 의 특성을 명세로 박아두는 의미
// ============================================================
