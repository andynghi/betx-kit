package money_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/shopspring/decimal"

	"github.com/andynghi/betx-kit/money"
)

func TestCurrencyValid(t *testing.T) {
	valid := []money.Currency{
		money.CurrencyUSD,
		money.CurrencySGD,
		money.CurrencyUSDT,
		money.CurrencyEUR,
		money.Currency("ABCDE"),
	}
	for _, c := range valid {
		if !c.Valid() {
			t.Fatalf("expected currency %q to be valid", c)
		}
	}

	invalid := []money.Currency{"", "US", "usd", "USD1", "ABCDEF", "US$"}
	for _, c := range invalid {
		if c.Valid() {
			t.Fatalf("expected currency %q to be invalid", c)
		}
	}
}

func TestMoneyConstructorsAndArithmetic(t *testing.T) {
	a, err := money.FromString("100.50", money.CurrencyUSD)
	if err != nil {
		t.Fatalf("FromString failed: %v", err)
	}
	b := money.MustFromString("25.75", money.CurrencyUSD)

	sum, err := a.Add(b)
	if err != nil {
		t.Fatalf("Add failed: %v", err)
	}
	if !sum.Equal(money.MustFromString("126.25", money.CurrencyUSD)) {
		t.Fatalf("sum = %s, want 126.25 USD", sum)
	}
	if !a.Equal(money.MustFromString("100.50", money.CurrencyUSD)) {
		t.Fatalf("a mutated after Add: %s", a)
	}

	diff, err := a.Sub(b)
	if err != nil {
		t.Fatalf("Sub failed: %v", err)
	}
	if !diff.Equal(money.MustFromString("74.75", money.CurrencyUSD)) {
		t.Fatalf("diff = %s, want 74.75 USD", diff)
	}

	prod := b.Mul(decimal.NewFromInt(2))
	if !prod.Equal(money.MustFromString("51.50", money.CurrencyUSD)) {
		t.Fatalf("prod = %s, want 51.50 USD", prod)
	}

	quot, err := prod.Div(decimal.NewFromInt(4))
	if err != nil {
		t.Fatalf("Div failed: %v", err)
	}
	if !quot.Round(2).Equal(money.MustFromString("12.88", money.CurrencyUSD)) {
		t.Fatalf("quot.Round(2) = %s, want 12.88 USD", quot.Round(2))
	}

	if _, err := prod.Div(decimal.Zero); !errors.Is(err, money.ErrDivisionByZero) {
		t.Fatalf("Div(0) err = %v, want ErrDivisionByZero", err)
	}

	neg := a.Neg()
	if !neg.IsNegative() || !neg.Abs().Equal(a) {
		t.Fatalf("Neg/Abs mismatch: neg=%s abs=%s", neg, neg.Abs())
	}

	zero, err := money.Zero(money.CurrencyUSDT)
	if err != nil || !zero.IsZero() || zero.IsPositive() || zero.IsNegative() {
		t.Fatalf("Zero unexpected: %v, err=%v", zero, err)
	}

	minor, err := money.FromMinorUnits(1050, 2, money.CurrencySGD)
	if err != nil {
		t.Fatalf("FromMinorUnits failed: %v", err)
	}
	if !minor.Equal(money.MustFromString("10.50", money.CurrencySGD)) {
		t.Fatalf("minor = %s, want 10.50 SGD", minor)
	}
	if _, err := money.FromMinorUnits(100, -1, money.CurrencySGD); !errors.Is(err, money.ErrInvalidAmount) {
		t.Fatalf("FromMinorUnits negative scale err = %v, want ErrInvalidAmount", err)
	}

	direct, err := money.New(decimal.New(4205, -2), money.CurrencyEUR)
	if err != nil || !direct.Amount().Equal(decimal.RequireFromString("42.05")) || direct.Currency() != money.CurrencyEUR {
		t.Fatalf("New unexpected: %v err=%v", direct, err)
	}

	cmp, err := a.Cmp(b)
	if err != nil || cmp != 1 {
		t.Fatalf("Cmp = %d, %v; want 1, nil", cmp, err)
	}

	sgd := money.MustFromString("10.00", money.CurrencySGD)
	if _, err := a.Add(sgd); !errors.Is(err, money.ErrCurrencyMismatch) {
		t.Fatalf("Add mismatch err = %v, want ErrCurrencyMismatch", err)
	}
	if _, err := a.Sub(sgd); !errors.Is(err, money.ErrCurrencyMismatch) {
		t.Fatalf("Sub mismatch err = %v, want ErrCurrencyMismatch", err)
	}
	if _, err := a.Cmp(sgd); !errors.Is(err, money.ErrCurrencyMismatch) {
		t.Fatalf("Cmp mismatch err = %v, want ErrCurrencyMismatch", err)
	}
	if a.Equal(sgd) {
		t.Fatal("Equal across different currencies should be false")
	}
}

func TestMoneyErrorsAndPanics(t *testing.T) {
	if _, err := money.New(decimal.Zero, money.Currency("bad")); !errors.Is(err, money.ErrInvalidCurrency) {
		t.Fatalf("New invalid currency err = %v", err)
	}
	if _, err := money.Zero(money.Currency("12")); !errors.Is(err, money.ErrInvalidCurrency) {
		t.Fatalf("Zero invalid currency err = %v", err)
	}
	if _, err := money.FromString("not-a-number", money.CurrencyUSD); !errors.Is(err, money.ErrInvalidAmount) {
		t.Fatalf("FromString invalid amount err = %v", err)
	}

	defer func() {
		if recover() == nil {
			t.Fatal("MustFromString did not panic on invalid input")
		}
	}()
	_ = money.MustFromString("bad", money.CurrencyUSD)
}

func TestMoneyJSON(t *testing.T) {
	orig := money.MustFromString("100.50", money.CurrencyUSD)
	data, err := json.Marshal(orig)
	if err != nil {
		t.Fatalf("MarshalJSON failed: %v", err)
	}
	const want = `{"amount":"100.5","currency":"USD"}`
	if string(data) != want {
		var check map[string]string
		if uErr := json.Unmarshal(data, &check); uErr != nil {
			t.Fatalf("invalid JSON %s: %v", data, uErr)
		}
		if check["currency"] != "USD" || !decimal.RequireFromString(check["amount"]).Equal(orig.Amount()) {
			t.Fatalf("unexpected JSON payload: %s", data)
		}
	}

	var decoded money.Money
	if err := json.Unmarshal([]byte(`{"amount":"100.50","currency":"USD"}`), &decoded); err != nil {
		t.Fatalf("UnmarshalJSON failed: %v", err)
	}
	if !decoded.Equal(orig) {
		t.Fatalf("decoded = %s, want %s", decoded, orig)
	}

	if err := json.Unmarshal([]byte(`{"currency":"USD"}`), &decoded); !errors.Is(err, money.ErrInvalidAmount) {
		t.Fatalf("missing amount err = %v, want ErrInvalidAmount", err)
	}
	if err := json.Unmarshal([]byte(`{"amount":"10.00","currency":"bad"}`), &decoded); !errors.Is(err, money.ErrInvalidCurrency) {
		t.Fatalf("invalid currency err = %v, want ErrInvalidCurrency", err)
	}
	var zeroMoney money.Money
	if _, err := json.Marshal(zeroMoney); !errors.Is(err, money.ErrInvalidCurrency) {
		t.Fatalf("MarshalJSON zero Money err = %v, want ErrInvalidCurrency", err)
	}
}

func TestOddsValidationAndExchangeMath(t *testing.T) {
	validCases := []string{"1.01", "1.5", "2", "2.50", "1000", "1000.00"}
	for _, s := range validCases {
		if _, err := money.OddsFromString(s); err != nil {
			t.Fatalf("OddsFromString(%q) failed: %v", s, err)
		}
	}

	invalidCases := []string{"", "0", "1.00", "1.009", "1.015", "2.500", "1000.01", "-2.00", "abc"}
	for _, s := range invalidCases {
		if _, err := money.OddsFromString(s); !errors.Is(err, money.ErrInvalidOdds) {
			t.Fatalf("OddsFromString(%q) err = %v, want ErrInvalidOdds", s, err)
		}
	}

	odds := money.MustOdds("2.50")
	if !odds.Decimal().Equal(decimal.RequireFromString("2.50")) {
		t.Fatalf("Decimal() = %s, want 2.50", odds.Decimal())
	}
	if odds.String() != "2.50" {
		t.Fatalf("String() = %q, want 2.50", odds.String())
	}

	stake := money.MustFromString("100.00", money.CurrencyUSD)

	backProfit, err := odds.BackProfit(stake)
	if err != nil || !backProfit.Equal(money.MustFromString("150.00", money.CurrencyUSD)) {
		t.Fatalf("BackProfit = %s, %v; want 150.00 USD", backProfit, err)
	}

	backPayout, err := odds.BackPayout(stake)
	if err != nil || !backPayout.Equal(money.MustFromString("250.00", money.CurrencyUSD)) {
		t.Fatalf("BackPayout = %s, %v; want 250.00 USD", backPayout, err)
	}

	layLiability, err := odds.LayLiability(stake)
	if err != nil || !layLiability.Equal(money.MustFromString("150.00", money.CurrencyUSD)) {
		t.Fatalf("LayLiability = %s, %v; want 150.00 USD", layLiability, err)
	}

	layProfit, err := odds.LayProfit(stake)
	if err != nil || !layProfit.Equal(stake) {
		t.Fatalf("LayProfit = %s, %v; want 100.00 USD", layProfit, err)
	}

	prob := money.MustOdds("4.00").ImpliedProbability()
	if !prob.Equal(decimal.RequireFromString("0.25")) {
		t.Fatalf("ImpliedProbability(4.00) = %s, want 0.25", prob)
	}

	negStake := stake.Neg()
	if _, err := odds.BackProfit(negStake); !errors.Is(err, money.ErrNegativeAmount) {
		t.Fatalf("BackProfit negative stake err = %v, want ErrNegativeAmount", err)
	}
	if _, err := odds.LayLiability(negStake); !errors.Is(err, money.ErrNegativeAmount) {
		t.Fatalf("LayLiability negative stake err = %v, want ErrNegativeAmount", err)
	}

	var zeroOdds money.Odds
	if !zeroOdds.ImpliedProbability().IsZero() {
		t.Fatalf("zero Odds ImpliedProbability = %s, want 0", zeroOdds.ImpliedProbability())
	}
	if _, err := zeroOdds.BackPayout(stake); !errors.Is(err, money.ErrInvalidOdds) {
		t.Fatalf("zero Odds BackPayout err = %v, want ErrInvalidOdds", err)
	}
}

func TestOddsJSON(t *testing.T) {
	orig := money.MustOdds("3.25")
	data, err := json.Marshal(orig)
	if err != nil {
		t.Fatalf("MarshalJSON failed: %v", err)
	}
	if string(data) != `"3.25"` {
		t.Fatalf("MarshalJSON = %s, want \"3.25\"", data)
	}

	var fromStr money.Odds
	if err := json.Unmarshal(data, &fromStr); err != nil {
		t.Fatalf("UnmarshalJSON string failed: %v", err)
	}
	if !fromStr.Decimal().Equal(orig.Decimal()) {
		t.Fatalf("fromStr = %s, want %s", fromStr, orig)
	}

	var fromNum money.Odds
	if err := json.Unmarshal([]byte(`3.25`), &fromNum); err != nil {
		t.Fatalf("UnmarshalJSON number failed: %v", err)
	}
	if !fromNum.Decimal().Equal(orig.Decimal()) {
		t.Fatalf("fromNum = %s, want %s", fromNum, orig)
	}

	if err := json.Unmarshal([]byte(`"0.99"`), &fromStr); !errors.Is(err, money.ErrInvalidOdds) {
		t.Fatalf("UnmarshalJSON invalid odds err = %v, want ErrInvalidOdds", err)
	}
}

func BenchmarkMoneyAdd(b *testing.B) {
	a := money.MustFromString("12345.67", money.CurrencyUSD)
	c := money.MustFromString("890.12", money.CurrencyUSD)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		res, err := a.Add(c)
		if err != nil {
			b.Fatal(err)
		}
		_ = res
	}
}

func BenchmarkLayLiability(b *testing.B) {
	odds := money.MustOdds("3.45")
	stake := money.MustFromString("250.00", money.CurrencyUSD)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		res, err := odds.LayLiability(stake)
		if err != nil {
			b.Fatal(err)
		}
		_ = res
	}
}

func BenchmarkBackPayout(b *testing.B) {
	odds := money.MustOdds("3.45")
	stake := money.MustFromString("250.00", money.CurrencyUSD)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		res, err := odds.BackPayout(stake)
		if err != nil {
			b.Fatal(err)
		}
		_ = res
	}
}
