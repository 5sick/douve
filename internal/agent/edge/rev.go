package edge

// Rev는 입구 판 번호다. 입구 프로세스(douve-edge)에 들어가는 코드가 바뀐 판에서만 Agent가 입구를 새로 시작한다
// (입구를 다시 시작하면 열려 있던 웹소켓이 끊기므로 Agent 업데이트마다 하지 않는다). docs/architecture.md "입구 프로세스".
//
// 입구 코드(edge·devnet·tunnel·edgeproc의 입구 쪽 파일, go.mod)가 바뀌면 rev_test.go가 실패한다.
// 그때 Rev를 1 올리고 RevSource를 시험이 알려 주는 값으로 바꾼다. Go·라이브러리 판(go.mod)도 포함된다:
// 인터넷에 닿는 프로세스라 보안 고침이 입구에도 가야 하기 때문이다.
const Rev = 3

// RevSource는 Rev를 정할 때의 입구 코드 해시다 (rev_test.go).
const RevSource = "6aed72347893ce9c"
