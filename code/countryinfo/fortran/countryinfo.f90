! Reads data/countryinfo.csv. gfortran countryinfo.f90
program countryinfo
  implicit none
  integer, parameter :: max_rows = 64
  character(len=64)  :: names(max_rows)
  character(len=256) :: languages(max_rows), line, path
  integer(kind=8)    :: populations(max_rows), total, tmp_pop
  character(len=256) :: tmp_str
  integer :: n, i, j, ios, c1, c2, c3

  path = 'data/countryinfo.csv'
  if (command_argument_count() > 0) call get_command_argument(1, path)
  open(unit=10, file=trim(path), status='old', action='read', iostat=ios)
  if (ios /= 0) stop 'cannot open input'

  read(10, '(A)') line
  n = 0
  do
    read(10, '(A)', iostat=ios) line
    if (ios /= 0) exit
    line = adjustl(line)
    if (len_trim(line) > 0 .and. line(len_trim(line):len_trim(line)) == achar(13)) line(len_trim(line):) = ' '
    c1 = index(line, ',')
    c2 = c1 + index(line(c1+1:), ',')
    c3 = c2 + index(line(c2+1:), ',')
    n = n + 1
    names(n) = line(:c1-1)
    read(line(c1+1:c2-1), *) populations(n)
    languages(n) = line(c3+1:)
    do i = 1, len_trim(languages(n))
      if (languages(n)(i:i) == ';') languages(n)(i:i) = ','
    end do
  end do
  close(10)

  do i = 1, n - 1
    do j = i + 1, n
      if (populations(j) > populations(i)) then
        tmp_pop = populations(i); populations(i) = populations(j); populations(j) = tmp_pop
        tmp_str = names(i); names(i) = names(j); names(j) = tmp_str(:64)
        tmp_str = languages(i); languages(i) = languages(j); languages(j) = tmp_str
      end if
    end do
  end do

  total = 0
  do i = 1, n
    total = total + populations(i)
    write(*, '(A10, 1X, I12, 2X, A)') names(i), populations(i), trim(languages(i))
  end do
  write(*, '(A10, 1X, I12)') 'total', total
end program countryinfo
