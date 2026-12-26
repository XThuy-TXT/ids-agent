# 2.1. Phân tích yêu cầu hệ thống

Hệ thống phục vụ một người dùng chính là người vận hành giám sát an ninh. Mục tiêu là biến hàng trăm cảnh báo rời rạc thành một danh sách ngắn các sự cố, mỗi sự cố có kết luận của AI kèm bằng chứng và biện pháp xử lý, để người vận hành chỉ còn việc đối chiếu và duyệt.

## 2.1.1. Yêu cầu chức năng

**Bảng 2.1. Yêu cầu chức năng của hệ thống**

| Mã | Yêu cầu | Module đáp ứng |
| --- | --- | --- |
| F1 | Đọc eve.json, chỉ giữ bản ghi cảnh báo, chuẩn hóa thời gian về giờ Việt Nam | parse_eve.py |
| F2 | Gom cảnh báo thành sự cố theo cặp IP nguồn – đích, tách đợt khi khoảng nghỉ vượt ngưỡng | group_incidents.py |
| F3 | Phân tích sự cố: loại tấn công, mức độ, mã ATT&CK, giải thích, biện pháp kèm mã M10xx | analyze_tool.py, analyze_batch.py |
| F4 | Chạy được hai chế độ có và không có tra cứu, cùng định dạng đầu ra | analyze_batch.py --lookup on/off |
| F5 | Lưu sự cố, cảnh báo gốc và kết quả; nạp lại không tạo bản ghi trùng | schema.sql, load_*.py |
| F6 | Kiểm tra kết quả agent trước khi lưu: giá trị hợp lệ, mã có trong bảng tra cứu | load_analyses.py, mitre.py |
| F7 | Dashboard: hàng đợi, chi tiết, bằng chứng, xác nhận/bác bỏ, lọc theo trạng thái và mức độ | dashboard.py |
| F8 | Tự làm mới khi có sự cố mới, làm nổi bật sự cố mức cao đang chờ duyệt | dashboard.py |
| F9 | Thống kê theo loại, mức độ, tỷ lệ xác nhận/bác bỏ, thời gian xử lý | 1_Thong_ke.py |
| F10 | Chấm nhiều cấu hình với cùng đáp án và cùng chỉ số | evaluate.py, baseline_suricata.py |

## 2.1.2. Yêu cầu phi chức năng

- Con người quyết định: mọi kết luận được lưu với trạng thái pending và chỉ thành chính thức khi người vận hành xác nhận.

- Kiểm chứng được: biện pháp phải có mã nằm trong dữ liệu ATT&CK đã tra; bản ghi có mã lạ bị loại khi nạp.

- An toàn khi hiển thị: các chuỗi lấy từ log có thể bị kẻ tấn công điều khiển, nên phải được escape trước khi đưa vào HTML.

- Bảo mật khóa API: khóa chỉ nằm trong tệp .env, được loại khỏi Git bằng .gitignore.

- Chi phí: chạy được trên gói miễn phí; chỉ phân tích sự cố chưa có kết quả và dừng an toàn khi hết hạn mức.

- Thời gian phản hồi: mục tiêu trung bình dưới 5 giây mỗi sự cố ở chế độ có tra cứu.

- Dựng lại được: các bước chạy ghi trong README; có chế độ phát lại không cần lab và mạng.

- Một người vận hành: hệ thống phục vụ một người dùng trên một máy, không đặt yêu cầu phân quyền.

## 2.1.3. Xác định các tác nhân

Phạm vi hệ thống gồm pipeline, agent, bộ tra cứu cục bộ, cơ sở dữ liệu và dashboard. Tác nhân được xác định theo vai trò tương tác qua ranh giới này. Một thành phần phần mềm bên trong hệ thống có thể tham gia xử lý mà không phải là tác nhân độc lập.

**Bảng 2.2. Vai trò và phạm vi tương tác của các tác nhân**

| Mục | Nội dung |
| --- | --- |
| Người vận hành | Khởi chạy phân tích, xem bằng chứng, duyệt kết luận và theo dõi thống kê. Trong lab, người này cũng chạy chương trình đánh giá. |
| Suricata | Nguồn dữ liệu bên ngoài, ghi sự kiện vào eve.json. Pipeline đọc tệp do người vận hành chọn. Cảm biến không trực tiếp thay đổi trạng thái duyệt. |
| Dịch vụ LLM | Nhận ngữ cảnh do agent gửi, trả yêu cầu gọi công cụ hoặc dự đoán. Không được ghi trực tiếp vào SQLite. |

## 2.1.4. Biểu đồ Use Case tổng quát

Hình 2.1 trình bày bảy chức năng của hệ thống. Người vận hành có thể xem hàng đợi và kiểm tra bằng chứng mà chưa cần đưa ra quyết định. Vì vậy, thao tác xác nhận hoặc bác bỏ được biểu diễn riêng.

![Hình 2.1. Biểu đồ Use Case tổng quát của hệ thống](img/tv3_uml_2_01.png)

*Hình 2.1. Biểu đồ Use Case tổng quát của hệ thống*

Chức năng nạp log và gom sự cố gồm UC01–UC02. UC03 có thể gọi UC04 khi cần tra cứu. Trên dashboard, UC05–UC06 phục vụ tra tìm, UC07 hiển thị bằng chứng, UC08–UC09 ghi quyết định và UC10 tổng hợp thống kê. Chức năng đánh giá cấu hình được thực hiện riêng bằng evaluate.py theo yêu cầu F10.

Trong các hình phân rã, «include» biểu thị hành vi bắt buộc, còn «extend» biểu thị hành vi chỉ phát sinh khi thỏa điều kiện.

## 2.1.5. Biểu đồ Use Case phân rã

![Hình 2.2. Phân rã Use Case xử lý log mới](img/tv3_uml_2_02.png)

*Hình 2.2. Phân rã Use Case xử lý log mới*

Khi đọc được cảnh báo hợp lệ, chương trình gom theo cặp IP và ghi bằng chứng. Với sự cố đã có phân tích, luồng dừng ở bước đối chiếu. Khi chưa có kết quả, UC03 được kích hoạt. UC04 chỉ phát sinh nếu mô hình yêu cầu tra cứu kỹ thuật.

![Hình 2.3. Phân rã Use Case duyệt sự cố](img/tv3_uml_2_03.png)

*Hình 2.3. Phân rã Use Case duyệt sự cố*

Người trực có thể xem danh sách mà chưa ra quyết định. Khi chọn một hàng, người trực kiểm tra bằng chứng trước khi xác nhận hoặc bác bỏ. Hai thao tác này được đặc tả riêng ở UC08 và UC09 vì có hậu điều kiện khác nhau.

Hình 2.4 trình bày các công việc khi mở trang thống kê. Sau khi đọc dữ liệu, ứng dụng tách các sự cố chưa có phân tích khỏi tập dùng để tổng hợp kết quả.

![Hình 2.4. Phân rã Use Case xem thống kê](img/tv3_uml_2_04.png)

*Hình 2.4. Phân rã Use Case xem thống kê*

Chẳng hạn, sau hai thao tác xác nhận và bác bỏ trên 30 sự cố, tiến độ xử lý là 2/30. Nếu mỗi loại quyết định xuất hiện một lần, tỷ lệ xác nhận và bác bỏ cùng bằng 1/2. Hai tỷ lệ này mô tả các quyết định đã thực hiện. Độ chính xác của mô hình được chấm riêng với nhãn chuẩn bằng evaluate.py theo yêu cầu F10.

## 2.1.6. Đặc tả các Use Case

Mười đặc tả dưới đây mô tả quy trình từ lúc tiếp nhận log đến khi người vận hành xem thống kê. Ký hiệu 2a, 2b chỉ các nhánh thay thế hoặc ngoại lệ phát sinh tại bước 2 của luồng chính.

**Bảng 2.3. Đặc tả Use Case tiếp nhận log EVE**

| Nội dung | Đặc tả |
| --- | --- |
| Tên Use Case | UC01. Tiếp nhận log EVE |
| Tác nhân | Người vận hành và nguồn dữ liệu Suricata. |
| Mô tả | Chọn các cảnh báo cần xử lý từ nhật ký EVE. Mỗi hàng đầu ra giữ thông tin nhận diện sự kiện và luật đã kích hoạt. |
| Điều kiện tiên quyết | Người vận hành có quyền đọc tệp EVE. Mỗi sự kiện được ghi dưới dạng một đối tượng JSON trên một dòng. |
| Luồng sự kiện chính | 1. Người vận hành chỉ định đường dẫn tới tệp log khi chạy pipeline.<br>2. Bộ đọc mở tệp và giải mã lần lượt từng dòng thành đối tượng JSON.<br>3. Hệ thống kiểm tra event_type và chỉ giữ các sự kiện có giá trị alert.<br>4. Với từng cảnh báo, hệ thống lấy thời gian, IP nguồn và đích, cổng, giao thức cùng thông tin trong đối tượng alert.<br>5. Pipeline chuyển các hàng đã đọc được sang bước gom sự cố và báo số lượng để đối chiếu. |
| Luồng thay thế/ngoại lệ | 2a. Không mở được tệp. Người vận hành kiểm tra lại đường dẫn và quyền đọc trước khi chạy lại.<br>2b. Dòng JSON không hợp lệ. Bộ đọc báo số dòng bị bỏ qua và tiếp tục với dòng sau.<br>3a. Sự kiện thuộc loại khác như flow hoặc dns. Hệ thống bỏ qua sự kiện đó.<br>5a. Không thu được cảnh báo hợp lệ. Không có sự cố mới để chuyển cho agent. |
| Hậu điều kiện | Các bản ghi cảnh báo đã đọc được chuyển sang UC02. Nhật ký gốc vẫn được giữ để kiểm tra bằng chứng. |

**Bảng 2.4. Đặc tả Use Case gom cảnh báo thành sự cố**

| Nội dung | Đặc tả |
| --- | --- |
| Tên Use Case | UC02. Gom cảnh báo thành sự cố |
| Tác nhân | Người vận hành thông qua pipeline. |
| Mô tả | Liên kết các cảnh báo cùng chiều truyền và gần nhau về thời gian để tạo một sự cố có thể tra cứu. |
| Điều kiện tiên quyết | UC01 đã tạo dữ liệu có các trường thời gian, địa chỉ, tên luật, cổng đích và giao thức. |
| Luồng sự kiện chính | 1. Hệ thống kiểm tra các cột bắt buộc và chuẩn hóa thời gian về múi giờ Việt Nam.<br>2. Chương trình phân nhóm theo cặp IP nguồn và đích có phân biệt chiều, sau đó sắp xếp theo thời gian trong từng nhóm.<br>3. Từ cảnh báo thứ hai, chương trình so sánh khoảng nghỉ với ngưỡng mặc định năm phút. Khi khoảng nghỉ vượt ngưỡng, chương trình mở đợt mới.<br>4. Với mỗi đợt, hệ thống tính thời điểm đầu và cuối, số cảnh báo, danh sách luật cùng các cổng đích.<br>5. Pipeline đối chiếu cặp IP, thời điểm đầu và cuối với incidents, cấp mã mới nếu cần rồi ghép các cảnh báo gốc vào sự cố. |
| Luồng thay thế/ngoại lệ | 1a. Thiếu cột bắt buộc. Hàm gom báo lỗi và không tiếp tục tính khoảng nghỉ.<br>1b. Hàng thiếu IP hoặc thời gian hợp lệ bị loại trước khi gom.<br>3a. Khoảng nghỉ đúng năm phút. Hai cảnh báo vẫn thuộc cùng đợt.<br>5a. Đã tồn tại sự cố trùng cả bốn giá trị đối chiếu. Pipeline dùng lại mã cũ. |
| Hậu điều kiện | Mỗi sự cố có một incident_id để UC03 phân tích và UC07 truy vấn. Hai hướng truyền ngược nhau được theo dõi riêng. |

**Bảng 2.5. Đặc tả Use Case phân tích sự cố mới**

| Nội dung | Đặc tả |
| --- | --- |
| Tên Use Case | UC03. Phân tích sự cố mới |
| Tác nhân | Người vận hành và dịch vụ LLM. |
| Mô tả | Tạo dự đoán loại hành vi, mức độ, lời giải thích và đề xuất xử lý cho sự cố chưa có kết luận. |
| Điều kiện tiên quyết | Sự cố đã có trong SQLite. Cấu hình gọi mô hình và thông tin xác thực của nhà cung cấp đã sẵn sàng. |
| Luồng sự kiện chính | 1. Pipeline xác định các incident_id chưa có hàng tương ứng trong analyses.<br>2. Chương trình chọn hàm phân tích theo chế độ có hoặc không tra cứu và gửi ngữ cảnh sự cố cho mô hình.<br>3. Khi mô hình yêu cầu tra mã trong chế độ có công cụ, agent thực hiện UC04 rồi chuyển kết quả tra lại cho mô hình.<br>4. Agent đọc câu trả lời có cấu trúc và kiểm tra các trường bắt buộc cùng mã sự cố.<br>5. Pipeline tập hợp các kết quả hợp lệ. Bộ nạp đối chiếu với dữ liệu tham chiếu và ghi kết luận vào analyses.<br>6. Người vận hành mở dashboard để kiểm tra kết quả chờ duyệt. |
| Luồng thay thế/ngoại lệ | 1a. Mã đã có phân tích. Pipeline bỏ qua mã này khi chọn việc mới.<br>3a. Mô hình kết luận bình thường. Không gán kỹ thuật và không yêu cầu biện pháp giảm thiểu.<br>4a. Hàm phân tích trả lỗi. Luồng chạy trực tiếp chờ một giây rồi thử lại một lần. Nếu vẫn lỗi, sự cố chưa có kết luận hợp lệ.<br>4b. Hết hạn mức. Pipeline dừng các lượt gọi tiếp theo và giữ các kết quả đã xử lý thành công. |
| Hậu điều kiện | Kết quả mới hợp lệ được đưa vào hàng chờ. Sự cố chưa phân tích được phân biệt với kết luận benign. |

**Bảng 2.6. Đặc tả Use Case tra cứu kỹ thuật ATT&CK**

| Nội dung | Đặc tả |
| --- | --- |
| Tên Use Case | UC04. Tra cứu kỹ thuật ATT&CK |
| Tác nhân | Dịch vụ LLM yêu cầu công cụ trong khi xử lý UC03. |
| Mô tả | Đối chiếu mã kỹ thuật và biện pháp với dữ liệu ATT&CK cục bộ để kiểm tra căn cứ của đề xuất. |
| Điều kiện tiên quyết | Chế độ tra cứu được bật. Agent đã nạp dữ liệu kỹ thuật và nhận yêu cầu lookup_attack từ mô hình. |
| Luồng sự kiện chính | 1. Agent đọc mã kỹ thuật trong đối số yêu cầu gọi công cụ.<br>2. Công cụ tra bản ghi tương ứng trong tập dữ liệu ATT&CK của dự án.<br>3. Agent trả mô tả kỹ thuật, chiến thuật và danh sách biện pháp cho mô hình, đồng thời ghi nhận mã đã tra.<br>4. Mô hình sử dụng dữ liệu được cung cấp để lập kết luận và chọn các mã biện pháp.<br>5. Trước khi chuyển kết quả về UC03, agent kiểm tra mã kỹ thuật thuộc loại hành vi đã chọn, đã được tra và các biện pháp thuộc kết quả tra của mã đó. |
| Luồng thay thế/ngoại lệ | 2a. Không có mã tương ứng. Không thể dùng mã này làm căn cứ cho một kết luận hợp lệ.<br>4a. Mô hình yêu cầu tra thêm kỹ thuật. Agent tiếp tục trong giới hạn số vòng công cụ được cấu hình.<br>5a. Kỹ thuật chưa được tra hoặc mã biện pháp nằm ngoài danh sách trả về. Bộ kiểm tra báo lỗi để UC03 xử lý. |
| Hậu điều kiện | Kết quả tra được dùng trong phiên phân tích hiện tại. Người vận hành có thể đối chiếu các mã được lưu khi mở UC07. |

**Bảng 2.7. Đặc tả Use Case xem danh sách sự cố**

| Nội dung | Đặc tả |
| --- | --- |
| Tên Use Case | UC05. Xem danh sách sự cố |
| Tác nhân | Người vận hành. |
| Mô tả | Theo dõi hàng đợi, nhận biết các sự cố mức cao và lựa chọn trường hợp cần kiểm tra tiếp. |
| Điều kiện tiên quyết | Dashboard truy cập được cơ sở dữ liệu của phiên làm việc. |
| Luồng sự kiện chính | 1. Người vận hành mở trang duyệt sự cố.<br>2. Dashboard đọc incidents và nối trái với analyses theo incident_id để giữ cả những sự cố chưa có kết quả.<br>3. Hệ thống tính tổng số chờ duyệt, số mức cao đang chờ và số kết quả đã xác nhận hoặc bác bỏ.<br>4. Hàng đợi ưu tiên nhóm chờ duyệt, sau đó đến nhóm chưa phân tích và nhóm đã duyệt. Trong cùng nhóm, ưu tiên mức độ cao rồi đến thời điểm bắt đầu gần nhất.<br>5. Người vận hành xem từng thẻ sự cố và chọn một mã để mở chi tiết. Nếu cần thu hẹp danh sách, thực hiện UC06. |
| Luồng thay thế/ngoại lệ | 2a. Chưa có sự cố. Trang hiển thị thông báo để người dùng kiểm tra nguồn nạp.<br>2b. Không có phân tích tương ứng. Sự cố được giữ trong dữ liệu với trạng thái chưa phân tích.<br>5a. Khi bật tự làm mới, ứng dụng kiểm tra thay đổi định kỳ 15 giây. Dữ liệu mới có thể làm thay đổi thứ tự hàng đợi. |
| Hậu điều kiện | Danh sách và các chỉ số phản ánh dữ liệu tại lần tải gần nhất. Việc xem không tự động xác nhận kết luận. |

**Bảng 2.8. Đặc tả Use Case tìm kiếm và lọc sự cố**

| Nội dung | Đặc tả |
| --- | --- |
| Tên Use Case | UC06. Tìm kiếm và lọc sự cố |
| Tác nhân | Người vận hành. |
| Mô tả | Thu hẹp hàng đợi theo tình trạng duyệt, mức độ hoặc từ khóa mà không sửa bản ghi gốc. |
| Điều kiện tiên quyết | UC05 đã tải danh sách sự cố. Người vận hành đang ở trang duyệt. |
| Luồng sự kiện chính | 1. Người vận hành chọn nhóm Chờ duyệt, Đã duyệt hoặc Tất cả.<br>2. Người vận hành chọn mức độ cần quan sát, chẳng hạn Cao.<br>3. Người vận hành nhập mã sự cố, địa chỉ IP hoặc loại hành vi vào ô tìm kiếm.<br>4. Ứng dụng loại khoảng trắng đầu cuối, chuyển từ khóa về chữ thường và bỏ dấu # ở đầu nếu có.<br>5. Hệ thống tìm chuỗi trong mã, IP nguồn, IP đích, tiêu đề và loại hành vi của các hàng còn lại. Người vận hành kiểm tra mã chính xác trước khi mở UC07. |
| Luồng thay thế/ngoại lệ | 2a. Không chọn mức độ. Các mức trong nhóm trạng thái đã chọn đều được giữ lại.<br>3a. Từ khóa trống. Chỉ áp dụng các điều kiện lọc hiện có.<br>5a. Không có hàng phù hợp. Người dùng xóa từ khóa hoặc mở rộng nhóm trạng thái rồi tìm lại.<br>5b. Có nhiều hàng chứa cùng chuỗi. Người dùng phân biệt bằng mã, thời gian và cặp IP. |
| Hậu điều kiện | Hàng đợi phản ánh tổ hợp điều kiện đang dùng. Người vận hành có thể xóa bộ lọc để trở về danh sách ban đầu. |

**Bảng 2.9. Đặc tả Use Case xem chi tiết sự cố**

| Nội dung | Đặc tả |
| --- | --- |
| Tên Use Case | UC07. Xem chi tiết sự cố |
| Tác nhân | Người vận hành. |
| Mô tả | Kiểm tra kết luận của agent bằng cách đối chiếu với cảnh báo gốc, thời gian và thông tin ATT&CK. |
| Điều kiện tiên quyết | Người dùng đã xác định được mã sự cố cần xem từ UC05 hoặc UC06. |
| Luồng sự kiện chính | 1. Người vận hành chọn nút xem sự cố trên thẻ tương ứng.<br>2. Dashboard lưu mã đang chọn trong phiên và hiển thị cặp IP, thời gian cùng số lượng cảnh báo.<br>3. Người vận hành đọc loại hành vi, mức độ, mã kỹ thuật và lời giải thích nếu có.<br>4. Khi người dùng mở mục cảnh báo gốc, giao diện trình bày các dòng đã truy vấn theo incident_id và sắp xếp theo thời gian.<br>5. Người vận hành đối chiếu tên luật, cổng đích và tần suất xuất hiện, sau đó kiểm tra các mã biện pháp đi kèm.<br>6. Nếu có đủ căn cứ, người vận hành chuyển sang UC08 hoặc UC09. |
| Luồng thay thế/ngoại lệ | 3a. Chưa có phân tích. Người vận hành có thể xem dữ liệu sẵn có, chưa thể duyệt kết luận.<br>3b. Kết quả là benign. Việc thiếu mã kỹ thuật là phù hợp với loại kết luận này.<br>4a. Chưa có dòng cảnh báo gốc được ghép. Người dùng kiểm tra lại tệp nạp, cặp địa chỉ và thời gian.<br>6a. Chưa đủ căn cứ. Người dùng rời trang và giữ nguyên trạng thái. |
| Hậu điều kiện | Kết luận và bằng chứng được đối chiếu trên cùng một sự cố. Việc mở trang chi tiết không ghi quyết định. |

**Bảng 2.10. Đặc tả Use Case xác nhận kết luận**

| Nội dung | Đặc tả |
| --- | --- |
| Tên Use Case | UC08. Xác nhận kết luận |
| Tác nhân | Người vận hành. |
| Mô tả | Ghi nhận việc người trực đồng ý với kết luận phân tích sau khi đã đối chiếu bằng chứng. |
| Điều kiện tiên quyết | UC07 đang hiển thị một kết quả có analysis_id và trạng thái pending. |
| Luồng sự kiện chính | 1. Người vận hành kiểm tra mã sự cố đang chọn trước khi ra quyết định.<br>2. Người vận hành nhấn Xác nhận kết luận.<br>3. Dashboard gọi set_status với mã phân tích và trạng thái confirmed.<br>4. SQLite cập nhật status cùng reviewed_at theo giờ cục bộ trong cùng câu lệnh. Ứng dụng hoàn tất giao dịch.<br>5. Giao diện thông báo đã xác nhận, tính lại tiến độ và chọn hàng chờ tiếp theo nếu còn.<br>6. Người vận hành mở nhóm Đã duyệt để kiểm tra kết quả vừa ghi. |
| Luồng thay thế/ngoại lệ | 2a. Chưa chắc chắn về bằng chứng. Người dùng không nhấn xác nhận, kết quả tiếp tục chờ.<br>5a. Không còn hàng chờ phù hợp. Người dùng có thể mở nhóm Đã duyệt hoặc Tất cả.<br>6a. Xác nhận nhầm. Người dùng mở lại hàng đã duyệt và đưa về pending. Hệ thống xóa reviewed_at trước khi người dùng chọn lại. |
| Hậu điều kiện | Quyết định được lưu là confirmed. Nhãn của agent vẫn giữ nguyên và không có thao tác chặn lưu lượng tự động. |

**Bảng 2.11. Đặc tả Use Case bác bỏ kết luận**

| Nội dung | Đặc tả |
| --- | --- |
| Tên Use Case | UC09. Bác bỏ kết luận |
| Tác nhân | Người vận hành. |
| Mô tả | Ghi nhận trường hợp nhận định của agent chưa phù hợp với bằng chứng hoặc bị đánh giá là báo động giả. |
| Điều kiện tiên quyết | Kết quả đang chờ duyệt. Người vận hành đã xem chi tiết và xác định đúng mã cần bác bỏ. |
| Luồng sự kiện chính | 1. Người vận hành đối chiếu mô tả hành vi với cảnh báo gốc, cặp IP và dịch vụ liên quan.<br>2. Người vận hành chọn Bác bỏ trên trang chi tiết.<br>3. Ứng dụng truyền analysis_id và trạng thái rejected cho set_status.<br>4. SQLite ghi rejected cùng thời điểm duyệt và hoàn tất giao dịch. Nội dung giải thích và kỹ thuật dự đoán được giữ nguyên.<br>5. Dashboard cập nhật số hàng đã bác bỏ và chuyển sang sự cố tiếp theo nếu có.<br>6. Người vận hành kiểm tra quyết định trên nhóm Đã duyệt hoặc mở UC10 để xem ảnh hưởng đến thống kê. |
| Luồng thay thế/ngoại lệ | 2a. Chỉ thiếu bằng chứng và chưa thể kết luận. Người vận hành giữ trạng thái pending thay vì bác bỏ ngay.<br>5a. Hàng vừa duyệt không còn trong bộ lọc Chờ duyệt. Chuyển sang Tất cả để tìm lại.<br>6a. Bác bỏ nhầm. Người dùng đưa kết quả về chờ duyệt, sau đó có thể thực hiện UC08. |
| Hậu điều kiện | Trạng thái hiện hành là rejected. Hệ thống không tự gán lại dự đoán thành benign và không sửa nhãn thực nghiệm. |

**Bảng 2.12. Đặc tả Use Case xem thống kê**

| Nội dung | Đặc tả |
| --- | --- |
| Tên Use Case | UC10. Xem thống kê |
| Tác nhân | Người vận hành. |
| Mô tả | Theo dõi số lượng sự cố, tỷ lệ quyết định và thời gian xử lý của các kết quả đang được lưu. |
| Điều kiện tiên quyết | Người vận hành có thể mở trang Thống kê và truy cập cùng cơ sở dữ liệu với trang duyệt. |
| Luồng sự kiện chính | 1. Người dùng mở trang Thống kê từ dashboard.<br>2. Ứng dụng đọc danh sách sự cố và kết quả hiện hành, tách các hàng đã có phân tích.<br>3. Hệ thống đếm số confirmed và rejected. Tổng hai số này là mẫu số chung của tỷ lệ xác nhận và tỷ lệ bác bỏ.<br>4. Ứng dụng tính trung bình processing_ms trên các giá trị có thời gian và tổng hợp theo loại hành vi, mức độ, giờ bắt đầu và mô hình.<br>5. Người dùng đối chiếu các chỉ số với hàng đợi rồi quay lại trang duyệt khi cần xem từng sự cố. |
| Luồng thay thế/ngoại lệ | 2a. Chưa có sự cố. Trang thông báo cơ sở dữ liệu trống.<br>2b. Có sự cố nhưng chưa có kết quả. Trang dừng sau phần thông tin tổng quan và hướng dẫn nạp phân tích.<br>3a. Chưa có quyết định. Hai tỷ lệ được hiển thị bằng dấu gạch ngang để tránh chia cho 0.<br>4a. Không có thời gian xử lý hợp lệ. Chỉ số thời gian trung bình để trống bằng dấu gạch ngang. |
| Hậu điều kiện | Người dùng xem được tình hình duyệt tại thời điểm truy vấn. Tỷ lệ đồng ý của người trực được phân biệt với độ chính xác đo bằng nhãn chuẩn. |
